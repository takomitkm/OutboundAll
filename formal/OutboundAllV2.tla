---- MODULE OutboundAllV2 ----
\* TLA+ model of the OutboundAll v2 Node bridge lifecycle and authorization.
\* This is an application-state model, not a crypto protocol proof.
\*
\* It models the implementation's admission pipeline explicitly:
\*   Accept (pending, counted against the global cap)
\*     -> WhoIsResolve / WhoIsFail (peer StableID binding + per-peer cap)
\*     -> Authorize (application allowlist)
\*     -> LocalDial (real state transition, only for admitted sessions)
\* and the revocation linearization point (RevokePeer atomically removes the
\* peer from the allowlist and drops its pending-bound and active sessions).
\*
\* Checked invariants: see OutboundAllV2.cfg and formal/README.md.
EXTENDS Naturals, FiniteSets

CONSTANTS
    PeerIds,          \* set of peer stable identities
    MaxConnections,   \* global cap over pending + active admissions
    PerPeerLimit      \* per-StableID cap over pending + active

VARIABLES
    nodeState,        \* NodeStopped | Starting | TailnetReady | ListenerReady | Draining | Stopping | Failed
    listenerOpen,     \* BOOL
    registry,         \* set of authorized peers (app allowlist)
    revoked,          \* set of revoked peers (revocation linearization point)
    pending,          \* pending admission records: [id |-> Nat, peer |-> PeerId \cup {"NONE"}]
    sessions,         \* active session records: [id |-> Nat, peer |-> PeerId]
    dialed            \* session ids whose local SSHD dial has happened

vars == <<nodeState, listenerOpen, registry, revoked, pending, sessions, dialed>>

NodeStates == {"NodeStopped", "Starting", "TailnetReady", "ListenerReady", "Draining", "Stopping", "Failed"}
Ids == 1..MaxConnections
PeerOrNone == PeerIds \cup {"NONE"}

Init ==
    /\ nodeState = "NodeStopped"
    /\ listenerOpen = FALSE
    /\ registry = {}
    /\ revoked = {}
    /\ pending = {}
    /\ sessions = {}
    /\ dialed = {}

TypeInvariant ==
    /\ nodeState \in NodeStates
    /\ listenerOpen \in BOOLEAN
    /\ registry \subseteq PeerIds
    /\ revoked \subseteq PeerIds
    /\ pending \subseteq [id : Ids, peer : PeerOrNone]
    /\ sessions \subseteq [id : Ids, peer : PeerIds]
    /\ dialed \subseteq Ids
    /\ \A t1 \in pending : \A t2 \in pending : t1.id = t2.id => t1 = t2
    /\ \A s1 \in sessions : \A s2 \in sessions : s1.id = s2.id => s1 = s2
    /\ \A t \in pending : \A s \in sessions : t.id /= s.id
    /\ \A sid \in dialed : \E s \in sessions : s.id = sid

\* ---- lifecycle transitions ----
NodeStart ==
    /\ nodeState = "NodeStopped"
    /\ nodeState' = "Starting"
    /\ UNCHANGED <<listenerOpen, registry, revoked, pending, sessions, dialed>>

TailnetUp ==
    /\ nodeState = "Starting"
    /\ nodeState' = "TailnetReady"
    /\ UNCHANGED <<listenerOpen, registry, revoked, pending, sessions, dialed>>

ListenerUp ==
    /\ nodeState = "TailnetReady"
    /\ listenerOpen = FALSE
    /\ listenerOpen' = TRUE
    /\ nodeState' = "ListenerReady"
    /\ UNCHANGED <<registry, revoked, pending, sessions, dialed>>

EnrollPeer(p) ==
    /\ p \in PeerIds
    /\ p \notin revoked
    /\ registry' = registry \cup {p}
    /\ UNCHANGED <<nodeState, listenerOpen, revoked, pending, sessions, dialed>>

\* Revocation linearization point: mark the peer revoked, remove it from the
\* allowlist, and atomically drop its pending-bound leases and active sessions.
\* Unbound pending connections have no peer yet; a later WhoIsResolve/bind
\* fails closed because p \in revoked.
RevokePeer(p) ==
    /\ p \in PeerIds
    /\ p \notin revoked
    /\ revoked' = revoked \cup {p}
    /\ registry' = registry \ {p}
    /\ pending' = {t \in pending : t.peer /= p}
    /\ sessions' = {s \in sessions : s.peer /= p}
    /\ dialed' = {s.id : s \in {s \in sessions : s.peer /= p}}
    /\ UNCHANGED <<nodeState, listenerOpen>>

\* ---- admission pipeline ----
\* Accept reserves a global admission lease BEFORE any goroutine/WhoIs work.
\* Pending leases count against MaxConnections.
Accept(sid) ==
    /\ nodeState = "ListenerReady"
    /\ listenerOpen = TRUE
    /\ sid \in Ids
    /\ \A t \in pending : t.id /= sid
    /\ \A s \in sessions : s.id /= sid
    /\ Cardinality(pending) + Cardinality(sessions) < MaxConnections
    /\ pending' = pending \cup {[id |-> sid, peer |-> "NONE"]}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, sessions, dialed>>

PeerLoad(p) ==
    Cardinality({t \in pending : t.peer = p}) +
    Cardinality({s \in sessions : s.peer = p})

\* WhoIs resolves the remote address to a StableID and binds the pending
\* lease. Per-peer limits are keyed by StableID, never by RemoteAddr.
WhoIsResolve(sid, p) ==
    /\ \E t \in pending :
         /\ t.id = sid
         /\ t.peer = "NONE"
         /\ p \in PeerIds
         /\ p \notin revoked
         /\ PeerLoad(p) < PerPeerLimit
         /\ pending' = (pending \ {t}) \cup {[id |-> sid, peer |-> p]}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, sessions, dialed>>

WhoIsFail(sid) ==
    /\ \E t \in pending : t.id = sid /\ t.peer = "NONE" /\ pending' = pending \ {t}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, sessions, dialed>>

\* Application authorization + atomic session registration. Revocation cannot
\* slip between the re-check and the registration: both happen in one step.
Authorize(sid) ==
    /\ \E t \in pending :
         /\ t.id = sid
         /\ t.peer \in PeerIds
         /\ t.peer \in registry
         /\ t.peer \notin revoked
         /\ pending' = pending \ {t}
         /\ sessions' = sessions \cup {[id |-> t.id, peer |-> t.peer]}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, dialed>>

\* Local SSHD dial is a real state transition, not a stutter step. It is only
\* enabled for an active session whose peer is authorized and not revoked.
LocalDial(sid) ==
    /\ \E s \in sessions :
         /\ s.id = sid
         /\ s.peer \in registry
         /\ s.peer \notin revoked
    /\ sid \notin dialed
    /\ dialed' = dialed \cup {sid}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, pending, sessions>>

CloseSession(sid) ==
    /\ \E s \in sessions : s.id = sid /\ sessions' = sessions \ {s}
    /\ dialed' = dialed \ {sid}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, pending>>

NodeStop ==
    /\ nodeState \in {"TailnetReady", "ListenerReady", "Failed"}
    /\ nodeState' = "Stopping"
    /\ listenerOpen' = FALSE
    /\ UNCHANGED <<registry, revoked, pending, sessions, dialed>>

Drain ==
    /\ nodeState = "Stopping"
    /\ sessions = {}
    /\ pending = {}
    /\ nodeState' = "Draining"
    /\ UNCHANGED <<listenerOpen, registry, revoked, pending, sessions, dialed>>

ListenerClose ==
    /\ nodeState = "Draining"
    /\ listenerOpen' = FALSE
    /\ nodeState' = "NodeStopped"
    /\ UNCHANGED <<registry, revoked, pending, sessions, dialed>>

FailStop ==
    /\ nodeState \in {"Starting", "TailnetReady", "ListenerReady"}
    /\ nodeState' = "Failed"
    /\ UNCHANGED <<listenerOpen, registry, revoked, pending, sessions, dialed>>

Next ==
    \/ NodeStart
    \/ TailnetUp
    \/ ListenerUp
    \/ \E p \in PeerIds : EnrollPeer(p)
    \/ \E p \in PeerIds : RevokePeer(p)
    \/ \E sid \in Ids : Accept(sid)
    \/ \E sid \in Ids, p \in PeerIds : WhoIsResolve(sid, p)
    \/ \E sid \in Ids : WhoIsFail(sid)
    \/ \E sid \in Ids : Authorize(sid)
    \/ \E sid \in Ids : LocalDial(sid)
    \/ \E sid \in Ids : CloseSession(sid)
    \/ NodeStop
    \/ Drain
    \/ ListenerClose
    \/ FailStop

Spec == Init /\ [][Next]_vars

\* ---- invariants ----
\* Every local SSHD dial belongs to a live session whose peer is currently
\* authorized and not revoked. Pending/unresolved connections never dial.
NoUnauthenticatedLocalDial ==
    \A sid \in dialed :
        \E s \in sessions : s.id = sid /\ s.peer \in registry /\ s.peer \notin revoked

\* No tracked session exists for a revoked peer.
NoNewSessionAfterRevocation ==
    \A s \in sessions : s.peer \notin revoked

\* Restating the tracked-session closure property for emphasis.
RevocationClosesTrackedSessions ==
    \A p \in revoked : \A s \in sessions : s.peer /= p

\* A pending lease that has already been bound to a peer must not belong to a
\* revoked peer (revocation drops bound pending leases atomically).
NoPendingBindAfterRevocation ==
    \A t \in pending : t.peer \in PeerIds => t.peer \notin revoked

\* Identity domains stay disjoint: registry never overlaps revoked.
NoCredentialConfusion ==
    registry \cap revoked = {}

\* Shutdown starts with the listener closed; no session can be admitted once
\* nodeState leaves ListenerReady.
ShutdownIsTerminal ==
    nodeState \in {"Stopping", "Draining", "NodeStopped"} => listenerOpen = FALSE

\* Sessions cannot exist without the lifecycle having opened the listener.
NoListenerBypass ==
    sessions /= {} => listenerOpen = TRUE \/ nodeState \in {"Stopping", "Draining", "NodeStopped"}

\* The global cap covers pending + active leases (the Stage A P0 fix).
GlobalCapRespected ==
    Cardinality(pending) + Cardinality(sessions) <= MaxConnections

\* Per-peer limits count pending and active leases keyed by StableID.
PerPeerCapRespected ==
    \A p \in PeerIds : PeerLoad(p) <= PerPeerLimit

====
