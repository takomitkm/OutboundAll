---- MODULE OutboundAllV2 ----
\* TLA+ model of the OutboundAll v2 Node bridge lifecycle and authorization.
\* This is an application-state model, not a crypto protocol proof.
\*
\* It models the implementation's admission pipeline explicitly:
\*   Accept (pending, counted against the global cap)
\*     -> WhoIsResolve / WhoIsFail (peer StableID binding + per-peer cap)
\*     -> Authorize (application allowlist + user-level grant/revocation check)
\*     -> LocalDial (real state transition, only for admitted sessions)
\* and the two revocation linearization points:
\*   RevokePeer   (device revocation: drops the peer, its pending leases,
\*                 and its active sessions)
\*   RevokeUser   (user revocation: marks the user revoked and atomically
\*                 closes every session whose device belongs to that user)
\*
\* User-level authorization: every enrolled peer (device) is bound to a Headscale
\* user (deviceOwner). A session is admitted only if the device's user is not
\* revoked AND has an explicit grant (userRegistry) for the local Node.
\* Checked invariants: see OutboundAllV2.cfg and formal/README.md.
EXTENDS Naturals, FiniteSets

CONSTANTS
    PeerIds,          \* set of peer stable identities
    UserIds,          \* set of Headscale user accounts (user-level authorization)
    NodeIds,          \* set of OutboundAll Node ids (per-user grant targets)
    LocalNode,        \* the id of the local Node this bridge protects (in NodeIds)
    MaxConnections,   \* global cap over pending + active admissions
    PerPeerLimit      \* per-StableID cap over pending + active

VARIABLES
    nodeState,        \* NodeStopped | Starting | TailnetReady | ListenerReady | Draining | Stopping | Failed
    listenerOpen,     \* BOOL
    registry,         \* set of authorized peers (app allowlist)
    revoked,          \* set of revoked peers (device revocation linearization point)
    userRegistry,     \* function: user -> subset of NodeIds (per-user node grants)
    userRevoked,      \* set of revoked users (user revocation linearization point)
    deviceOwner,      \* set of verified device->user records: [peer, user]
                      \* a peer with no record has no verified owner and fails
                      \* the user-level admission check fail-closed
    pending,          \* pending admission records: [id |-> Nat, peer |-> PeerId \cup {"NONE"}]
    sessions,         \* active session records: [id |-> Nat, peer |-> PeerId]
    dialed            \* session ids whose local SSHD dial has happened

vars == <<nodeState, listenerOpen, registry, revoked, userRegistry, userRevoked, deviceOwner, pending, sessions, dialed>>

NodeStates == {"NodeStopped", "Starting", "TailnetReady", "ListenerReady", "Draining", "Stopping", "Failed"}
Ids == 1..MaxConnections
PeerOrNone == PeerIds \cup {"NONE"}

Init ==
    /\ nodeState = "NodeStopped"
    /\ listenerOpen = FALSE
    /\ registry = {}
    /\ revoked = {}
    /\ userRegistry = [u \in UserIds |-> {}]
    /\ userRevoked = {}
    /\ deviceOwner = {}
    /\ pending = {}
    /\ sessions = {}
    /\ dialed = {}

TypeInvariant ==
    /\ nodeState \in NodeStates
    /\ listenerOpen \in BOOLEAN
    /\ registry \subseteq PeerIds
    /\ revoked \subseteq PeerIds
    /\ userRevoked \subseteq UserIds
    /\ userRegistry \in [UserIds -> SUBSET NodeIds]
    /\ deviceOwner \subseteq [peer : PeerIds, user : UserIds]
    /\ \A d1, d2 \in deviceOwner : d1.peer = d2.peer => d1 = d2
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
    /\ UNCHANGED <<listenerOpen, registry, revoked, pending, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

TailnetUp ==
    /\ nodeState = "Starting"
    /\ nodeState' = "TailnetReady"
    /\ UNCHANGED <<listenerOpen, registry, revoked, pending, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

ListenerUp ==
    /\ nodeState = "TailnetReady"
    /\ listenerOpen = FALSE
    /\ listenerOpen' = TRUE
    /\ nodeState' = "ListenerReady"
    /\ UNCHANGED <<registry, revoked, pending, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

EnrollPeer(p) ==
    /\ p \in PeerIds
    /\ p \notin revoked
    /\ registry' = registry \cup {p}
    /\ UNCHANGED <<nodeState, listenerOpen, revoked, pending, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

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
    /\ UNCHANGED <<nodeState, listenerOpen, userRegistry, userRevoked, deviceOwner>>

\* ---- user-level authorization actions ----
\* BindDevice records the verified device->user ownership for a peer. This is
\* the point at which a WhoIs-verified identity becomes bound to a Headscale
\* user. A peer with no record fails the user-level admission check.
BindDevice(p, u) ==
    /\ p \in PeerIds
    /\ u \in UserIds
    /\ p \notin revoked
    /\ \A d \in deviceOwner : d.peer /= p
    /\ deviceOwner' = deviceOwner \cup {[peer |-> p, user |-> u]}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, userRegistry, userRevoked, pending, sessions, dialed>>

\* GrantUser grants user u explicit access to LocalNode. Idempotent: granting
\* twice leaves the same set. Does not admit anything; admission still requires
\* the device to be bound and not revoked.
GrantUser(u) ==
    /\ u \in UserIds
    /\ u \notin userRevoked
    /\ userRegistry' = [x \in UserIds |->
                          IF x = u THEN userRegistry[x] \cup {LocalNode}
                          ELSE userRegistry[x]]
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, userRevoked, deviceOwner, pending, sessions, dialed>>

\* User revocation linearization point: mark the user revoked and atomically
\* close every pending lease and active session whose device belongs to that
\* user, in the same step. Device ownership records are retained (the device
\* may still be bound to other non-revoked users via other records); admission
\* fails closed because u \in userRevoked makes UserGranted(u) false.
RevokeUser(u) ==
    /\ u \in UserIds
    /\ u \notin userRevoked
    /\ userRevoked' = userRevoked \cup {u}
    /\ pending' = {t \in pending : \A d \in deviceOwner :
                      d.peer = t.peer => d.user /= u}
    /\ sessions' = {s \in sessions : \A d \in deviceOwner :
                        d.peer = s.peer => d.user /= u}
    /\ dialed' = {s.id : s \in {s \in sessions : \A d \in deviceOwner :
                                  d.peer = s.peer => d.user /= u}}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, userRegistry, deviceOwner>>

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
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

PeerLoad(p) ==
    Cardinality({t \in pending : t.peer = p}) +
    Cardinality({s \in sessions : s.peer = p})

\* ---- user-level authorization helpers ----
\* The verified owner (Headscale user) of peer p, as a set. Empty for peers
\* with no verified device record (fail-closed: no owner -> not granted).
DeviceOwners(p) ==
    {u \in UserIds : \E d \in deviceOwner : d.peer = p /\ d.user = u}

\* A user is granted access to the local Node iff it has an explicit grant
\* for LocalNode in userRegistry AND is not revoked.
UserGranted(u) ==
    u \in UserIds /\ u \notin userRevoked /\ LocalNode \in userRegistry[u]

\* A peer's device is admitted for the local Node only when it has a verified
\* owner that is granted (not revoked + has an explicit grant).
PeerUserGranted(p) ==
    \E u \in DeviceOwners(p) : UserGranted(u)

\* Active sessions whose device belongs to user u.
SessionsOfUser(u) ==
    {s \in sessions : \E d \in deviceOwner : d.peer = s.peer /\ d.user = u}

\* Pending leases whose device belongs to user u.
PendingOfUser(u) ==
    {t \in pending : t.peer \in PeerIds /\ \E d \in deviceOwner :
         d.peer = t.peer /\ d.user = u}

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
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

WhoIsFail(sid) ==
    /\ \E t \in pending : t.id = sid /\ t.peer = "NONE" /\ pending' = pending \ {t}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

\* Application authorization + atomic session registration. Revocation cannot
\* slip between the re-check and the registration: both happen in one step.
\* User-level check is part of admission: the peer's device must have a
\* verified owner that is granted (not revoked + has an explicit grant for
\* LocalNode). A peer with no verified owner fails closed.
Authorize(sid) ==
    /\ \E t \in pending :
         /\ t.id = sid
         /\ t.peer \in PeerIds
         /\ t.peer \in registry
         /\ t.peer \notin revoked
         /\ PeerUserGranted(t.peer)
         /\ pending' = pending \ {t}
         /\ sessions' = sessions \cup {[id |-> t.id, peer |-> t.peer]}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, dialed, userRegistry, userRevoked, deviceOwner>>

\* Local SSHD dial is a real state transition, not a stutter step. It is only
\* enabled for an active session whose peer is authorized and not revoked.
LocalDial(sid) ==
    /\ \E s \in sessions :
         /\ s.id = sid
         /\ s.peer \in registry
         /\ s.peer \notin revoked
    /\ sid \notin dialed
    /\ dialed' = dialed \cup {sid}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, pending, sessions, userRegistry, userRevoked, deviceOwner>>

CloseSession(sid) ==
    /\ \E s \in sessions : s.id = sid /\ sessions' = sessions \ {s}
    /\ dialed' = dialed \ {sid}
    /\ UNCHANGED <<nodeState, listenerOpen, registry, revoked, pending, userRegistry, userRevoked, deviceOwner>>

NodeStop ==
    /\ nodeState \in {"TailnetReady", "ListenerReady", "Failed"}
    /\ nodeState' = "Stopping"
    /\ listenerOpen' = FALSE
    /\ UNCHANGED <<registry, revoked, pending, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

Drain ==
    /\ nodeState = "Stopping"
    /\ sessions = {}
    /\ pending = {}
    /\ nodeState' = "Draining"
    /\ UNCHANGED <<listenerOpen, registry, revoked, pending, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

ListenerClose ==
    /\ nodeState = "Draining"
    /\ listenerOpen' = FALSE
    /\ nodeState' = "NodeStopped"
    /\ UNCHANGED <<registry, revoked, pending, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

FailStop ==
    /\ nodeState \in {"Starting", "TailnetReady", "ListenerReady"}
    /\ nodeState' = "Failed"
    /\ UNCHANGED <<listenerOpen, registry, revoked, pending, sessions, dialed, userRegistry, userRevoked, deviceOwner>>

Next ==
    \/ NodeStart
    \/ TailnetUp
    \/ ListenerUp
    \/ \E p \in PeerIds : EnrollPeer(p)
    \/ \E p \in PeerIds : RevokePeer(p)
    \/ \E p \in PeerIds, u \in UserIds : BindDevice(p, u)
    \/ \E u \in UserIds : GrantUser(u)
    \/ \E u \in UserIds : RevokeUser(u)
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

\* ---- user-level authorization invariants ----
\* Every active session's device must belong to a verified, granted user. A
\* peer with no device record, or whose user is revoked or lacks an explicit
\* grant for LocalNode, must not have a tracked session. This is the user-level
\* analogue of NoUnauthenticatedLocalDial.
NoUnauthorizedUserAccess ==
    \A s \in sessions :
        \E d \in deviceOwner :
            d.peer = s.peer /\ UserGranted(d.user)

\* After a user is revoked, no new session may be admitted for any of that
\* user's devices. Equivalently: every active session's device user is not in
\* userRevoked.
NoNewSessionAfterUserRevocation ==
    \A s \in sessions :
        \A d \in deviceOwner : d.peer = s.peer => d.user \notin userRevoked

\* User revocation closes all tracked sessions whose device belongs to the
\* revoked user, at the linearization point. Restates the closure property
\* for the user-level revocation.
UserRevocationClosesAllUserSessions ==
    \A u \in userRevoked :
        \A s \in sessions :
            \A d \in deviceOwner : d.peer = s.peer => d.user /= u

\* No device identity confusion: a device is bound to at most one verified
\* user (no impersonation / dual-owner confusion). Ownership records are
\* retained across user revocation (admission fails closed via
\* NoUnauthorizedUserAccess / NoNewSessionAfterUserRevocation), so this
\* invariant is the uniqueness property, restated independently of TypeInvariant.
NoDeviceIdentityConfusion ==
    \A p \in PeerIds :
        Cardinality(DeviceOwners(p)) <= 1

====
