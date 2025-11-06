# Apache Ranger UserSync - Architecture Diagrams

## Visual Guide to UserSync Flow and Architecture

---

## Diagram 1: Overall System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      RANGER USERSYNC SERVICE                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌────────────────┐                                             │
│  │ Service Entry  │                                             │
│  │ Point (main)   │                                             │
│  │                │                                             │
│  │ UnixAuthentic- │                                             │
│  │ ationService   │                                             │
│  └───────┬────────┘                                             │
│          │                                                       │
│          │ Starts                                                │
│          ▼                                                       │
│  ┌────────────────┐        ┌──────────────┐                    │
│  │  UserGroupSync │◄──────►│ UserGroupSync│                    │
│  │   (Thread)     │        │    Config    │                    │
│  └───────┬────────┘        └──────────────┘                    │
│          │                                                       │
│          │ Creates                                               │
│          ▼                                                       │
│  ┌────────────────────────────────────────┐                    │
│  │          SOURCE LAYER                   │                    │
│  │  ┌──────────────────────────────────┐  │                    │
│  │  │  Single Source (Original)        │  │                    │
│  │  │  - UnixUserGroupBuilder          │  │                    │
│  │  │  - LdapUserGroupBuilder          │  │                    │
│  │  │  - FileSourceUserGroupBuilder    │  │                    │
│  │  └──────────────────────────────────┘  │                    │
│  │  ┌──────────────────────────────────┐  │                    │
│  │  │  Multi-Source Sequential (NEW!)  │  │                    │
│  │  │  - CompositeUserGroupSource      │  │                    │
│  │  │    ├─ Source 1                   │  │                    │
│  │  │    ├─ Source 2                   │  │                    │
│  │  │    └─ Source N                   │  │                    │
│  │  └──────────────────────────────────┘  │                    │
│  │  ┌──────────────────────────────────┐  │                    │
│  │  │  Multi-Source Parallel (NEW!)    │  │                    │
│  │  │  - ParallelCompositeUserGroupSrc │  │                    │
│  │  │    ├─ Thread 1 → Source 1        │  │                    │
│  │  │    ├─ Thread 2 → Source 2        │  │                    │
│  │  │    └─ Thread N → Source N        │  │                    │
│  │  └──────────────────────────────────┘  │                    │
│  └────────────────────────────────────────┘                    │
│                      │                                          │
│                      │ Sends data to                            │
│                      ▼                                          │
│  ┌────────────────────────────────────────┐                    │
│  │           SINK LAYER                    │                    │
│  │  ┌──────────────────────────────────┐  │                    │
│  │  │  PolicyMgrUserGroupBuilder       │  │                    │
│  │  │  - Batches user/group data       │  │                    │
│  │  │  - Sends via REST API            │  │                    │
│  │  └──────────────────────────────────┘  │                    │
│  └────────────────────────────────────────┘                    │
│                      │                                          │
└──────────────────────┼──────────────────────────────────────────┘
                       │
                       │ HTTP/HTTPS
                       ▼
┌─────────────────────────────────────────────────────────────────┐
│                     RANGER ADMIN SERVER                          │
│                                                                  │
│  ┌─────────────────────────────────────────────────────┐       │
│  │  REST API Endpoints:                                 │       │
│  │  - POST /service/xusers/secure/users                 │       │
│  │  - POST /service/xusers/secure/groups                │       │
│  │  - POST /service/xusers/ugsync/auditinfo             │       │
│  └──────────────────────┬───────────────────────────────┘       │
│                         │                                        │
│                         ▼                                        │
│  ┌─────────────────────────────────────────────────────┐       │
│  │              DATABASE                                │       │
│  │  - x_user table                                      │       │
│  │  - x_group table                                     │       │
│  │  - x_group_users table                               │       │
│  └──────────────────────────────────────────────────────┘       │
└──────────────────────────────────────────────────────────────────┘
```

---

## Diagram 2: Sequential Multi-Source Flow

```
Time ──────────────────────────────────────────────────►

Main Thread (UserGroupSync):
┌─────┐     ┌──────────────────────────────┐     ┌─────┐
│Init │────►│    Periodic Sync Loop        │────►│ ... │
└─────┘     └──────────┬───────────────────┘     └─────┘
                       │
                       │ Every sync cycle
                       ▼
            CompositeUserGroupSource.updateSink()
                       │
            ┌──────────┴──────────┬──────────┬─────────────┐
            │                     │          │             │
            ▼                     ▼          ▼             ▼
    ┌───────────────┐    ┌───────────┐ ┌──────────┐  ┌──────────┐
    │ Unix Source   │    │ LDAP.1    │ │ LDAP.2   │  │ LDAP.3   │
    │ Sync (2s)     │    │Sync (10s) │ │Sync (8s) │  │Sync (5s) │
    └───────┬───────┘    └─────┬─────┘ └────┬─────┘  └────┬─────┘
            │                  │            │             │
            │ Sequential execution (one after another)    │
            │                  │            │             │
            └──────────────────┴────────────┴─────────────┘
                               │
                               ▼
                    ┌──────────────────┐
                    │   Sink           │
                    │ (Ranger Admin)   │
                    └──────────────────┘

Total Time: 2s + 10s + 8s + 5s = 25 seconds per cycle
```

---

## Diagram 3: Parallel Multi-Source Flow

```
Time ──────────────────────────────────────────────────►

Main Thread (UserGroupSync):
┌─────┐     ┌───────────────────┐     ┌─────┐
│Init │────►│  Monitors Threads │────►│ ... │
└─────┘     └───────────────────┘     └─────┘
                       │
                       │ Starts once
                       ▼
        ParallelCompositeUserGroupSource.updateSink()
                       │
            Creates and starts threads
                       │
        ┌──────────────┼──────────────┬──────────────┐
        │              │              │              │
        ▼              ▼              ▼              ▼
   Thread 1       Thread 2        Thread 3      Thread 4
┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
│ Unix     │   │ LDAP.1   │   │ LDAP.2   │   │ LDAP.3   │
│ Source   │   │ Source   │   │ Source   │   │ Source   │
├──────────┤   ├──────────┤   ├──────────┤   ├──────────┤
│ Interval:│   │ Interval:│   │ Interval:│   │ Interval:│
│ 5 min    │   │ 1 hour   │   │ 2 hours  │   │ 6 hours  │
└────┬─────┘   └────┬─────┘   └────┬─────┘   └────┬─────┘
     │              │              │              │
     │ All run in parallel (simultaneously)       │
     │              │              │              │
     └──────────────┴──────────────┴──────────────┘
                    │
                    ▼
         ┌──────────────────┐
         │   Sink           │
         │ (Thread-safe)    │
         │ (Ranger Admin)   │
         └──────────────────┘

Timeline:
0s:     All threads start initial sync
2s:     Unix completes (fastest)
10s:    LDAP.2 completes
12s:    LDAP.1 completes (slowest)
        ↓
300s:   Thread 1 syncs again (Unix - 5 min)
600s:   Thread 1 syncs again
3600s:  Thread 2 syncs again (LDAP.1 - 1 hour)
7200s:  Thread 3 syncs again (LDAP.2 - 2 hours)

Total Initial Sync Time: ~12 seconds (vs 25s sequential)
```

---

## Diagram 4: Source Creation Decision Tree

```
UserGroupSyncConfig.getUserGroupSource()
    │
    ├─ Read: ranger.usersync.sync.source.multi.enabled
    │
    ├─ Is multi-source enabled?
    ├─────┬─────────────────────┐
    NO    │                     │ YES
    │     │                     │
    ▼     │                     ▼
┌───────────────┐     ┌──────────────────────────────┐
│ Single Source │     │ getUserGroupSourceMulti()    │
│               │     │                              │
│ Read:         │     │ Read: ranger.usersync.sync.  │
│ ranger.user   │     │       source.multi.list      │
│ sync.sync     │     │ Example: "unix,ldap.1,ldap.2"│
│ .source       │     │                              │
│               │     │ Is parallel enabled?         │
│ "unix" →      │     ├────┬──────────────────┐      │
│  UnixUser     │     NO   │                  │ YES  │
│  GroupBuilder │     │    │                  │      │
│               │     ▼    │                  ▼      │
│ "ldap" →      │  ┌──────────────┐    ┌──────────────────┐
│  LdapUser     │  │ Sequential   │    │ Parallel         │
│  GroupBuilder │  │ Composite    │    │ Composite        │
│               │  │              │    │                  │
└───────┬───────┘  │ Composite    │    │ Parallel         │
        │          │ UserGroup    │    │ Composite        │
        │          │ Source       │    │ UserGroup        │
        │          │              │    │ Source           │
        │          │ Sources sync │    │                  │
        │          │ sequentially │    │ Each source in   │
        │          │ one by one   │    │ own thread with  │
        │          │              │    │ own interval     │
        │          └──────┬───────┘    └────────┬─────────┘
        │                 │                     │
        │                 │                     │
        └─────────────────┴─────────────────────┘
                          │
                          ▼
                   Return UserGroupSource
```

---

## Diagram 5: IndexedLdapUserGroupBuilder Architecture

```
Configuration:
  ranger.usersync.sync.source.multi.list = "ldap.1,ldap.2"
  ranger.usersync.ldap.1.url = "ldap://server1:389"
  ranger.usersync.ldap.1.binddn = "cn=admin,dc=domain1,dc=com"
  ranger.usersync.ldap.2.url = "ldap://server2:389"
  ranger.usersync.ldap.2.binddn = "cn=admin,dc=domain2,dc=com"
            │
            ▼
┌─────────────────────────────────────────────────────────┐
│   IndexedLdapUserGroupBuilder (index=1)                 │
│   ┌──────────────────────────────────────┐              │
│   │ 1. Read indexed properties:          │              │
│   │    - ldap.1.url                      │              │
│   │    - ldap.1.binddn                   │              │
│   │    - ldap.1.ldapbindpassword         │              │
│   │    - ldap.1.user.searchbase          │              │
│   │    - ... etc                         │              │
│   └──────────────┬───────────────────────┘              │
│                  │                                       │
│   ┌──────────────▼───────────────────────┐              │
│   │ 2. Map to non-indexed:               │              │
│   │    ldap.1.url → ldap.url             │              │
│   │    ldap.1.binddn → ldap.binddn       │              │
│   │    (temporarily during init/sync)    │              │
│   └──────────────┬───────────────────────┘              │
│                  │                                       │
│   ┌──────────────▼───────────────────────┐              │
│   │ 3. Delegate to:                      │              │
│   │    LdapUserGroupBuilder              │              │
│   │    (reads non-indexed properties)    │              │
│   │                                      │              │
│   │    Connects to: ldap://server1:389  │              │
│   └──────────────────────────────────────┘              │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│   IndexedLdapUserGroupBuilder (index=2)                 │
│   Similar process but with ldap.2.* properties          │
│   Connects to: ldap://server2:389                       │
└─────────────────────────────────────────────────────────┘
```

---

## Diagram 6: Data Flow (Sequential Multi-Source)

```
SOURCES:                    COMPOSITE:              SINK:           DESTINATION:
                                                                    
┌──────────┐                                                       
│  Unix    │──┐                                                    
│ /etc/    │  │                                                    
│ passwd   │  │                                                    
└──────────┘  │            ┌──────────┐                           
              ├───────────►│          │                           
┌──────────┐  │            │ Composite│                           
│ LDAP     │  │            │ User     │        ┌────────┐         ┌──────────┐
│ Server 1 │──┼───────────►│ Group    │───────►│ Policy │────────►│ Ranger   │
│ (AD)     │  │            │ Source   │        │  Mgr   │  REST   │  Admin   │
└──────────┘  │            │          │        │ User   │  API    │          │
              │            │ Sequential        │ Group  │         │ Database │
┌──────────┐  │            │ Execution│        │Builder │         │          │
│ LDAP     │  │            │          │        └────────┘         └──────────┘
│ Server 2 │──┘            └──────────┘                           
│ (AD)     │                                                       
└──────────┘                                                       
                                                                   
Sequential Execution:                                              
  Unix    : ████░░░░░░░░ (2s)                                     
  LDAP.1  : ░░░░██████████░░░░ (10s)                              
  LDAP.2  : ░░░░░░░░░░░░████████ (8s)                             
  Total   : ████████████████████ (20s)                            
```

---

## Diagram 7: Data Flow (Parallel Multi-Source)

```
SOURCES:                    COMPOSITE:              SINK:           DESTINATION:

┌──────────┐               ┌──────────┐                           
│  Unix    │──────────────►│ Thread 1 │                           
│ /etc/    │  Loop every   │ Source   │───┐                       
│ passwd   │  5 minutes    │ SyncTask │   │                       
└──────────┘               └──────────┘   │                       
                                           │                       
┌──────────┐               ┌──────────┐   │      ┌────────┐       ┌──────────┐
│ LDAP     │──────────────►│ Thread 2 │───┼─────►│ Policy │──────►│ Ranger   │
│ Server 1 │  Loop every   │ Source   │   │Thread│  Mgr   │ REST  │  Admin   │
│ (AD)     │  1 hour       │ SyncTask │   │ Safe │ User   │ API   │          │
└──────────┘               └──────────┘   │ Sink │ Group  │       │ Database │
                                           │      │Builder │       │          │
┌──────────┐               ┌──────────┐   │      └────────┘       └──────────┘
│ LDAP     │──────────────►│ Thread 3 │───┘                       
│ Server 2 │  Loop every   │ Source   │                           
│ (AD)     │  2 hours      │ SyncTask │                           
└──────────┘               └──────────┘                           

Parallel Execution:
  Unix    : ██░░░░░░░░░░  ██░░░░░░░░  ██░░░░░░  (2s every 5min)
  LDAP.1  : ██████████░░░░░░░░░░░░░░  ██████████ (10s every 1hr)
  LDAP.2  : ████████░░░░░░░░░░░░░░░░░░  ████████ (8s every 2hr)
  
  All run simultaneously!
  Total time per cycle: max(2s, 10s, 8s) = 10s (vs 20s sequential)
```

---

## Diagram 8: Configuration Decision Flow

```
START: UserSync loads configuration
    │
    ▼
┌─────────────────────────────────────────┐
│ Read: ranger.usersync.sync.source.     │
│       multi.enabled                     │
└────────────┬────────────────────────────┘
             │
      ┌──────┴──────┐
      │             │
    FALSE         TRUE
      │             │
      ▼             ▼
┌──────────┐  ┌─────────────────────────────────┐
│ SINGLE   │  │ Read: ranger.usersync.sync.     │
│ SOURCE   │  │       source.parallel.enabled   │
│          │  └────────────┬────────────────────┘
│ Read:    │               │
│ ranger.  │        ┌──────┴──────┐
│ usersync │        │             │
│ .sync    │      FALSE          TRUE
│ .source  │        │             │
│          │        ▼             ▼
│ Use:     │  ┌──────────┐  ┌──────────────┐
│ - unix   │  │SEQUENTIAL│  │  PARALLEL    │
│ - ldap   │  │ MULTI    │  │  MULTI       │
│ - custom │  │          │  │              │
└──────────┘  │ Shared   │  │ Per-source   │
              │ interval │  │ intervals    │
              │          │  │              │
              │ One      │  │ N threads    │
              │ thread   │  │              │
              └──────────┘  └──────────────┘
```

---

## Diagram 9: Sink Data Flow

```
SOURCE(S)                          SINK                         RANGER ADMIN
                                                                
┌──────────┐                   ┌─────────────┐                
│ Unix     │─────┐             │ Receives:   │                
│ Source   │     │             │             │                
└──────────┘     │             │ Map<String, │                
                 │             │  Map<String,│                
┌──────────┐     ├────────────►│   String>>  │                
│ LDAP.1   │─────┤             │ sourceUsers │                
│ Source   │     │             │             │                
└──────────┘     │             │ Map<String, │     ┌─────────────┐
                 │             │  Map<String,│     │ Transform   │
┌──────────┐     │             │   String>>  │────►│ to Ranger   │
│ LDAP.2   │─────┘             │sourceGroups │     │ format      │
│ Source   │                   │             │     └──────┬──────┘
└──────────┘                   │ Map<String, │            │
                               │  Set<String>>           │
All send user/group data       │ sourceGroup │            │
to sink via:                   │    Users    │            │
addOrUpdateUsersGroups()       └─────────────┘            │
                                                           │
                                                           ▼
                                                  ┌─────────────────┐
                                                  │ Batch into      │
                                                  │ chunks          │
                                                  │ (max 1000/call) │
                                                  └────────┬────────┘
                                                           │
                                                           ▼
                                                  ┌─────────────────┐
                                                  │ REST API Calls: │
                                                  │                 │
                                                  │ POST /service/  │
                                                  │  xusers/secure/ │
                                                  │  users          │
                                                  │                 │
                                                  │ POST /service/  │
                                                  │  xusers/secure/ │
                                                  │  groups         │
                                                  └────────┬────────┘
                                                           │
                                                           ▼
                                                  ┌─────────────────┐
                                                  │ Ranger Admin    │
                                                  │ Stores in DB:   │
                                                  │ - x_user        │
                                                  │ - x_group       │
                                                  │ - x_group_users │
                                                  └─────────────────┘
```

---

## Diagram 10: Thread Model Comparison

### Single Source (Original)
```
JVM Process: ranger-usersync
├─ Main Thread
├─ UnixUserSyncThread ──► Sync ──► Sleep ──► Sync ──► Sleep ──► ...
└─ MetricsThread (optional)
```

### Sequential Multi-Source
```
JVM Process: ranger-usersync
├─ Main Thread
├─ UnixUserSyncThread
│  └─ Sync Source 1 → Sync Source 2 → Sync Source 3 → Sleep → Repeat
└─ MetricsThread (optional)
```

### Parallel Multi-Source (NEW!)
```
JVM Process: ranger-usersync
├─ Main Thread
├─ UnixUserSyncThread (monitors)
├─ RangerUserSync-unix ───► Sync ──► Sleep(5min) ──► Sync ──► ...
├─ RangerUserSync-ldap.1 ─► Sync ──► Sleep(1hr)  ──► Sync ──► ...
├─ RangerUserSync-ldap.2 ─► Sync ──► Sleep(2hr)  ──► Sync ──► ...
└─ MetricsThread (optional)

All source threads run independently and simultaneously!
```

---

## Entry Point Usage Matrix

| Entry Point | Use Case | Mode | When to Use |
|-------------|----------|------|-------------|
| **UnixAuthenticationService.main()** | Production service | All | Normal operation |
| **UserGroupSync.main()** | Direct sync testing | All | Testing, debugging |
| **UnixUserGroupBuilder.main()** | Unix-only one-time | Single | Testing Unix source |
| **LdapUserGroupBuilder.main()** | LDAP-only one-time | Single | Testing LDAP source |
| **FileSourceUserGroupBuilder.main()** | File-only one-time | Single | Testing File source |

---

## Quick Reference: Where to Look

### Understanding Overall Flow
1. Start: `UnixAuthenticationService.java` → `main()` method
2. Sync Loop: `UserGroupSync.java` → `run()` method
3. Source Selection: `UserGroupSyncConfig.java` → `getUserGroupSource()`

### Understanding Multi-Source
1. Sequential: `CompositeUserGroupSource.java` → `updateSink()`
2. Parallel: `ParallelCompositeUserGroupSource.java` → `updateSink()`
3. Per-thread sync: `SourceSyncTask.java` → `run()`

### Understanding Sources
1. Unix: `UnixUserGroupBuilder.java` → `updateSink()`
2. LDAP: `LdapUserGroupBuilder.java` → `updateSink()`
3. Indexed LDAP: `IndexedLdapUserGroupBuilder.java` → `init()` and `updateSink()`
4. File: `FileSourceUserGroupBuilder.java` → `updateSink()`

### Understanding Sink
1. Ranger Integration: `PolicyMgrUserGroupBuilder.java` → `addOrUpdateUsersGroups()`
2. REST Client: `RangerUgSyncRESTClient.java` → API calls

---

## Summary

**Main Entry Point**: `org.apache.ranger.authentication.UnixAuthenticationService.main()`

**Key Decision Point**: `UserGroupSyncConfig.getUserGroupSource()`
- This is where multi-source logic lives
- Determines single vs multi, sequential vs parallel
- Creates appropriate source implementation

**Execution Models**:
1. **Single Source**: 1 thread, 1 source, 1 interval
2. **Sequential Multi**: 1 thread, N sources, 1 interval, sequential execution
3. **Parallel Multi**: N+1 threads, N sources, N intervals, parallel execution

**Data Flow**: Sources → Composite (optional) → Sink → Ranger Admin → Database

The architecture is **clean, extensible, and backward compatible**!


