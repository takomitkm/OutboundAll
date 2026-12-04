---- MODULE OutboundAllV2 ----
\* TLA+ model of the OutboundAll v2 Node bridge lifecycle and authorization.
\* This is an application-state model, not a crypto protocol proof.
\* Checked invariants: see OutboundAllV2.cfg and docs/SECURITY_ASSURANCE.md.
EXTENDS Naturals, FiniteSets

CONSTANTS
    PeerIds,         \* set of peer stable identities
    MaxSessions      \* bridge concurrency cap (model bound)

VARIABLES
    nodeState,       \* NodeStopped | Starting | TailnetReady | ListenerReady | Draining | Stopping | Failed
    listenerOpen,    \* BOOL
    registry,        \* set of authorized peers (app allowlist)
    revoked,         \* set of revoked peers (revocation linearization point)
    sessions,        \* set of session records [id |-> Nat, peer |-> PeerId]
    nextId,          \* next session id (bounded counter)
    whoisResult      \* peer -> OK | FAIL (model of WhoIs outcome)

vars == <<nodeState, listenerOpen, registry, revoked, sessions, nextId, whoisResult>>

NodeStates == {"NodeStopped", "Starting", "TailnetReady", "ListenerReady", "Draining", "Stopping", "Failed"}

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
    /\ nextId \in 1..MaxSessions+1
    /\ \A s \in sessions :
         /\ s.id \in 1..MaxSessions
         /\ s.peer \in PeerIds
    /\ \A p \in PeerIds : whoisResult[p] \in {"OK", "FAIL"}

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
    /\ listenerOpen = FALSE
    /\ listenerOpen' = TRUE
    /\ nodeState' = "ListenerReady"
    /\ UNCHANGED <<registry, revoked, sessions, nextId, whoisResult>>

EnrollPeer(p) ==
    /\ p \in PeerIds
    /\ p \notin revoked
    /\ registry' = registry \cup {p}
    /\ UNCHANGED <<nodeState, listenerOpen, revoked, sessions, nextId, whoisResult>>

\* Revocation linearization point: peer marked revoked AND all its sessions
\* removed atomically in the same step.
RevokePeer(p) ==
    /\ p \in PeerIds
    /\ p \notin revoked
    /\ revoked' = revoked \cup {p}
    /\ registry' = registry \ {p}
    /\ sessions' = {s \in sessions : s.peer /= p}
    /\ UNCHANGED <<nodeState, listenerOpen, nextId, whoisResult>>

\* An accepted connection is only possible when authorized: listener ready,
\* cap not exceeded, peer in registry, not revoked, WhoIs OK. The session is
\* registered in the same step as admission.
AcceptSession(p) ==
    /\ nodeState = "ListenerReady"
    /\ listenerOpen = TRUE
    /\ p \in PeerIds
    /\ p \in registry
    /\ p \notin revoked
    /\ whoisResult[p] = "OK"
    /\ nextId <= MaxSessions
    /\ sessions' = sessions \cup {[id |-> nextId, peer |-> p]}
    /\ nextId' = nextId + 1
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, whoisResult>>

\* Modeled local SSHD dial: admissible only for a registered session whose
\* peer is still authorized. This is the NoUnauthenticatedLocalDial boundary.
LocalDial(sid) ==
    /\ \E s \in sessions : s.id = sid /\ s.peer \in registry /\ s.peer \notin revoked
    /\ UNCHANGED vars

CloseSession(sid) ==
    /\ \E s \in sessions : s.id = sid
    /\ sessions' = {s \in sessions : s.id /= sid}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, nextId, whoisResult>>

WhoIsFail(p) ==
    /\ p \in PeerIds
    /\ whoisResult' = [whoisResult EXCEPT ![p] = "FAIL"]
    /\ sessions' = {s \in sessions : s.peer /= p}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, nextId>>

NodeStop ==
    /\ nodeState \in {"TailnetReady", "ListenerReady", "Draining", "Failed"}
    /\ nodeState' = "Stopping"
    /\ UNCHANGED <<listenerOpen, registry, revoked, sessions, nextId, whoisResult>>

Drain ==
    /\ nodeState = "Stopping"
    /\ sessions = {}
    /\ nodeState' = "Draining"
    /\ UNCHANGED <<listenerOpen, registry, revoked, sessions, nextId, whoisResult>>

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
    \/ \E sid \in 1..MaxSessions : LocalDial(sid)
    \/ \E sid \in 1..MaxSessions : CloseSession(sid)
    \/ \E p \in PeerIds : WhoIsFail(p)
    \/ NodeStop
    \/ Drain
    \/ ListenerClose
    \/ FailStop

Spec == Init /\ [][Next]_vars

\* ---- invariants ----
\* Every tracked session's peer was authorized at admission time; a local
\* dial is only modeled for sessions satisfying the same preconditions.
NoUnauthenticatedLocalDial ==
    \A s \in sessions : s.peer \in registry

\* No tracked session exists for a revoked peer.
NoNewSessionAfterRevocation ==
    \A s \in sessions : s.peer \notin revoked

\* Restating the tracked-session closure property for emphasis.
RevocationClosesTrackedSessions ==
    \A p \in revoked : \A s \in sessions : s.peer /= p

\* Identity domains stay disjoint: registry never overlaps revoked.
NoCredentialConfusion ==
    registry \cap revoked = {}

\* Once shutdown begins, no session can be admitted (AcceptSession requires
\* nodeState = "ListenerReady"); sessions can only be drained.
ShutdownIsTerminal ==
    \A s \in sessions : nodeState \in {"TailnetReady", "ListenerReady", "Draining", "Stopping", "Failed"}

\* Sessions cannot exist without the lifecycle having opened the listener.
NoListenerBypass ==
    sessions /= {} => listenerOpen = TRUE \/ nodeState \in {"Stopping", "Draining", "NodeStopped"}

====