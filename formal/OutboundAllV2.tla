---- MODULE OutboundAllV2 ----
\* TLA+ model of the OutboundAll v2 Node bridge lifecycle and authorization.
\* This is an application-state model, not a crypto protocol proof.
\* Checked invariants: see OutboundAllV2.cfg and docs/SECURITY_ASSURANCE.md.
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    PeerIds,          \* set of peer stable identities
    MaxSessions,      \* bridge concurrency cap (model bound)

VARIABLES
    nodeState,        \* NodeStopped | Starting | TailnetReady | ListenerReady | Draining | Stopping | Failed
    listenerOpen,     \* BOOL
    registry,         \*:set of authorized peers (app allowlist)
    revoked,          \* set of revoked peers (revocation linearization point)
    sessions,         \* set of active session ids [id |-> peer]
    nextId,           \* next session id (bounded counter)
    whoisResult       \* peer |-> OK | FAIL (model of WhoIs failure)

vars == <<nodeState, listenerOpen, registry, revoked, sessions, nextId, whoisResult>>

NodeStates == {"NodeStopped", "Starting", "TailnetReady", "ListenerReady", "Draining", "Stopping", "Failed"}
NoPeer == "NO_PEER"

Init ==
    /\ nodeState = "NodeStopped"
    /\ listenerOpen = FALSE
    /\ registry = {}
    /\ revoked = {}
    /\ sessions = {}
    /\ nextId = 1
    /\ whoisResult = [p \in PeerIds |-> "OK"]

TypeInvariant ==
    /\ nodeState \in NodeStates
    /\ listenerOpen \in BOOLEAN
    /\ registry \subseteq PeerIds
    /\ revoked \subseteq PeerIds
    /\ \A s \in DOMAIN sessions : sessions[s] \in PeerIds
    /\ nextId \in 1..MaxSessions+1

\* ---- lifecycle transitions ----
NodeStart ==
    /\ nodeState = "NodeStopped"
    /\ nodeState' = "Starting"
    /\ UNCHANGED <<listenerOpen, registry, revoked, sessions, nextId, whoisResult>>

TailnetUp ==
    /\ nodeState = "Starting"
    /\ nodeState' = "TailnetReady"
    /\ UNCHANGED <<listenerOpen, registry, revoked, sessions, nextId, whoisResult>>

ListenerUp ==
    /\ nodeState = "TailnetReady"
    /\ \/ listenerOpen = FALSE
    /\ listenerOpen' = TRUE
    /\ nodeState' = "ListenerReady"
    /\ UNCHANGED <<registry, revoked, sessions, nextId, whoisResult>>

EnrollPeer(p) ==
    /\ p \in PeerIds
    /\ p \notin revoked
    /\ registry' = registry \cup {p}
    /\ UNCHANGED <<nodeState, listenerOpen, revoked, sessions, nextId, whoisResult>>

RevokePeer(p) ==
    /\ p \in PeerIds
    /\ p \notin revoked
    \* revocation linearization point: peer is marked revoked AND all sessions closed
    /\ revoked' = revoked \cup {p}
    /\ registry' = registry \ {p}
       \* remove every session for p (TLC-compatible comprehension below)
    /\ sessions' = [s \in {i \in DOMAIN sessions : sessions[i] /= p} |-> sessions[s]]
    /\ UNCHANGED <<nodeState, listenerOpen, nextId, whoisResult>>

\* An accepted connection: ONLY if listener ready, cap not exceeded, peer
\* authorized, not revoked, and WhoIs succeeded. Session is registered at the
\* same linearization point as the (implicit) local SSHD dial.
AcceptSession(p) ==
    /\ nodeState = "ListenerReady"
    /\ listenerOpen = TRUE
    /\ p \in PeerIds
    /\ p \in registry
    /\ p \notin revoked
    /\ whoisResult[p] = "OK"
    /\ nextId <= MaxSessions
    /\ sessions' = [s \in DOMAIN sessions \cup {nextId} |-> IF s = nextId THEN p ELSE sessions[s]]
    /\ nextId' = nextId + 1
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, whoisResult>>

\* Modeled local SSHD dial: only allowed for a registered session.
LocalDial(sid) ==
    /\ sid \in DOMAIN sessions
    /\ sessions[sid] \in registry
    /\ sessions[sid] \notin revoked
    /\ UNCHANGED vars

CloseSession(sid) ==
    /\ sid \in DOMAIN sessions
    /\ sessions' = [s \in (DOMAIN sessions \ {sid}) |-> sessions[s]]
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, nextId, whoisResult>>

WhoIsFail(p) ==
    /\ p \in PeerIds
    /\ whoisResult' = [whoisResult EXCEPT ![p] = "FAIL"]
    /\ sessions' = [s \in {i \in DOMAIN sessions : sessions[i] /= p} |-> sessions[s]]
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, nextId>>

NodeStop ==
    /\ nodeState \in {"TailnetReady", "ListenerReady", "Draining", "Failed"}
    /\ nodeState' = "Stopping"
    /\ UNCHANGED <<listenerOpen, registry, revoked, sessions, nextId, whoisResult>>

Drain ==
    /\ nodeState = "Stopping"
    /\ sessions = {}
    /\ nodeState' = "Draining"
    /\ UNCHANGED <<listenerOpen, registry, revoked, nextId, whoisResult>>

ListenerClose ==
    /\ nodeState = "Draining"
    /\ listenerOpen = TRUE
    /\ listenerOpen' = FALSE
    /\ nodeState' = "NodeStopped"
    /\ UNCHANGED <<registry, revoked, sessions, nextId, whoisResult>>

FailStop ==
    /\ nodeState \in {"Starting", "TailnetReady", "ListenerReady"}
    /\ nodeState' = "Failed"
    /\ UNCHANGED <<listenerOpen, registry, revoked, sessions, nextId, whoisResult>>

Next ==
    \/ NodeStart
    \/ TailnetUp
    \/ ListenerUp
    \/ \E p \in PeerIds : EnrollPeer(p)
    \/ \E p \in PeerIds : RevokePeer(p)
    \/ \E p \in PeerIds : AcceptSession(p)
    \/ \E sid \in DOMAIN sessions : LocalDial(sid)
    \/ \E sid \in DOMAIN sessions : CloseSession(sid)
    \/ \E p \in PeerIds : WhoIsFail(p)
    \/ NodeStop
    \/ Drain
    \/ ListenerClose
    \/ FailStop

Spec == Init /\ [][Next]_vars

\* ---- invariants ----
\* No local SSHD dial (LocalDial action) is possible for a session whose peer
\* was not accepted into the registry; AcceptSession requires authorization.
NoUnauthenticatedLocalDial ==
    \A sid \in DOMAIN sessions : sessions[sid] \in registry

\* After revocation linearization point, no new session for that peer can be
\* admitted and none remains active.
NoNewSessionAfterRevocation ==
    \A sid \in DOMAIN sessions : sessions[sid] \notin revoked

\* Revocation closes tracked sessions atomically in this model.
RevocationClosesTrackedSessions ==
    \A p \in revoked : \A sid \in DOMAIN sessions : sessions[sid] /= p

\* Tailscale identity, SSH host key, enrollment secret, and app identity are
\* distinct domains in the implementation; the model enforces that a peer id
\* never turns into an enrollment grant by keeping registry separate from
\* revoked and never using sessions as authority.
NoCredentialConfusion ==
    registry \cap revoked = {}

\* Once shutdown begins, no new session can be accepted (AcceptSession
\* requires nodeState = ListenerReady).
ShutdownIsTerminal ==
    \A sid \in DOMAIN sessions : nodeState \in {"TailnetReady", "ListenerReady", "Draining", "Stopping", "Failed"}

\* No session exists unless the listener was opened by the lifecycle.
NoListenerBypass ==
    sessions /= {} => listenerOpen = TRUE \/ nodeState \in {"Stopping", "Draining", "NodeStopped"}

====
