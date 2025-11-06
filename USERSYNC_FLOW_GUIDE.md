# Apache Ranger UserSync - Complete Flow Guide

## Overview

This guide explains all entry points and the complete flow of the Apache Ranger UserSync process, including the new multi-source sync functionality.

---

## Entry Points

There are **3 main entry points** into the UserSync process:

### 1. **Service Entry Point** (Production)
**Class**: `org.apache.ranger.authentication.UnixAuthenticationService`  
**Method**: `public static void main(String[] args)`  
**Location**: `unixauthservice/src/main/java/org/apache/ranger/authentication/UnixAuthenticationService.java`

**Started by**:
- System service: `sudo service ranger-usersync start`
- Init.d script: `/etc/init.d/ranger-usersync start`
- Direct script: `/usr/bin/ranger-usersync start`

**Command**:
```bash
java -Dproc_rangerusersync \
     -Dlogback.configurationFile=file:${CONF_DIR}/logback.xml \
     ${JAVA_OPTS} \
     -cp "${CLASSPATH}" \
     org.apache.ranger.authentication.UnixAuthenticationService \
     -enableUnixAuth
```

### 2. **Direct Sync Entry Point** (Testing/Standalone)
**Class**: `org.apache.ranger.usergroupsync.UserGroupSync`  
**Method**: `public static void main(String[] args)`  
**Location**: `ugsync/src/main/java/org/apache/ranger/usergroupsync/UserGroupSync.java`

**Use case**: Direct testing without the authentication service wrapper

**Command**:
```bash
java -cp "${CLASSPATH}" org.apache.ranger.usergroupsync.UserGroupSync
```

### 3. **Source-Specific Entry Points** (Testing/One-time sync)

#### a) **Unix Source**
**Class**: `org.apache.ranger.unixusersync.process.UnixUserGroupBuilder`  
**Location**: `ugsync/src/main/java/org/apache/ranger/unixusersync/process/UnixUserGroupBuilder.java`

```bash
java -cp "${CLASSPATH}" org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
```

#### b) **LDAP Source**
**Class**: `org.apache.ranger.ldapusersync.process.LdapUserGroupBuilder`  
**Location**: `ugsync/src/main/java/org/apache/ranger/ldapusersync/process/LdapUserGroupBuilder.java`

```bash
java -cp "${CLASSPATH}" org.apache.ranger.ldapusersync.process.LdapUserGroupBuilder
```

#### c) **File Source**
**Class**: `org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder`  
**Location**: `ugsync/src/main/java/org/apache/ranger/unixusersync/process/FileSourceUserGroupBuilder.java`

```bash
java -cp "${CLASSPATH}" \
     org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder \
     /path/to/usergroups.csv
```

---

## Complete Startup Flow

### Phase 1: Service Initialization

```
┌─────────────────────────────────────────────────────────┐
│ 1. System Service Start                                 │
│    /etc/init.d/ranger-usersync start                    │
│    or: sudo service ranger-usersync start               │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────┐
│ 2. Init Script (initd)                                  │
│    - Check if already running (PID file)                │
│    - Run as 'ranger' user                               │
│    - Execute: /usr/bin/ranger-usersync start            │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────┐
│ 3. ranger-usersync-services.sh                          │
│    - Set JAVA_HOME and classpath                        │
│    - Set JVM options (-Xmx, -Xms)                       │
│    - Execute Java command with:                         │
│      org.apache.ranger.authentication.                  │
│      UnixAuthenticationService -enableUnixAuth          │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────┐
│ 4. UnixAuthenticationService.main()                     │
│    - Parse command line args                            │
│    - Create UnixAuthenticationService instance          │
│    - Initialize HA (High Availability) if enabled       │
│    - Call run()                                         │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
```

### Phase 2: UserSync Process Initialization

```
┌─────────────────────────────────────────────────────────┐
│ 5. UnixAuthenticationService.run()                      │
│    ├─ startUnixUserGroupSyncProcess()  ← SYNC STARTS    │
│    ├─ Sleep(5000ms)                                     │
│    └─ startService() (Unix auth server - optional)      │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────┐
│ 6. startUnixUserGroupSyncProcess()                      │
│    - Create UserGroupSync instance                      │
│    - Create Thread("UnixUserSyncThread")                │
│    - Set as NON-daemon thread                           │
│    - Start thread                                       │
│    - Start UserSyncMetricsProducer (if enabled)         │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────┐
│ 7. UserGroupSync.run() [In separate thread]             │
│    ┌─ Phase A: Initialization Loop                      │
│    │  └─ while (initPending)                            │
│    │     ├─ Check HA active status                      │
│    │     ├─ Initialize sink                             │
│    │     ├─ Initialize source                           │
│    │     ├─ Perform initial sync                        │
│    │     └─ Set initPending = false                     │
│    │                                                     │
│    └─ Phase B: Periodic Sync Loop                       │
│       └─ while (true)                                   │
│          ├─ Sleep(syncInterval)                         │
│          ├─ Check HA active status                      │
│          └─ syncUserGroup()                             │
└─────────────────────────────────────────────────────────┘
```

---

## Detailed Flow with Multi-Source Support

### Step-by-Step Execution Flow

#### Step 1-4: Service Startup (Standard)
See Phase 1 above - these steps are unchanged

#### Step 5: UserSync Thread Creation
```java
// In UnixAuthenticationService.startUnixUserGroupSyncProcess()
UserGroupSync syncProc = new UserGroupSync();
Thread newSyncProcThread = new Thread(syncProc);
newSyncProcThread.setName("UnixUserSyncThread");
newSyncProcThread.setDaemon(false);
newSyncProcThread.start();
```

#### Step 6: Configuration Loading
```java
// In UserGroupSync.run()
UserGroupSyncConfig config = UserGroupSyncConfig.getInstance();
```

**Configuration loads from (in order)**:
1. `ranger-ugsync-default.xml` (defaults)
2. `core-site.xml` (Hadoop config)
3. `ranger-ugsync-site.xml` (site-specific overrides)

#### Step 7: HA Check
```java
if (UserGroupSyncConfig.isUgsyncServiceActive()) {
    // Only proceed if this is the active node (HA mode)
}
```

#### Step 8: Sink Initialization
```java
ugSink = UserGroupSyncConfig.getInstance().getUserGroupSink();
LOG.info("initializing sink: {}", ugSink.getClass().getName());
ugSink.init();
```

**Default Sink**: `PolicyMgrUserGroupBuilder`  
**Purpose**: Sends users/groups to Ranger Admin via REST API

#### Step 9: Source Initialization (🆕 MULTI-SOURCE LOGIC)

This is where the new multi-source functionality kicks in:

```java
ugSource = UserGroupSyncConfig.getInstance().getUserGroupSource();
LOG.info("initializing source: {}", ugSource.getClass().getName());
ugSource.init();
```

**getUserGroupSource() Decision Tree**:

```
UserGroupSyncConfig.getUserGroupSource()
    │
    ├─ Is multi-source enabled?
    │  │
    │  ├─ NO → Single source mode (existing)
    │  │  │
    │  │  └─ getUserGroupSourceClassName()
    │  │     ├─ SYNC_SOURCE = "unix" → UnixUserGroupBuilder
    │  │     ├─ SYNC_SOURCE = "ldap" → LdapUserGroupBuilder
    │  │     └─ Or use source.impl.class property
    │  │
    │  └─ YES → Multi-source mode (NEW!)
    │     │
    │     └─ getUserGroupSourceMulti()
    │        │
    │        ├─ Is parallel enabled?
    │        │  │
    │        │  ├─ NO → Sequential Mode
    │        │  │  │
    │        │  │  └─ Create CompositeUserGroupSource
    │        │  │     ├─ Parse source list: "unix,ldap.1,ldap.2"
    │        │  │     ├─ For each source:
    │        │  │     │  ├─ unix → UnixUserGroupBuilder
    │        │  │     │  ├─ ldap → LdapUserGroupBuilder
    │        │  │     │  ├─ ldap.N → IndexedLdapUserGroupBuilder(N)
    │        │  │     │  └─ com.example.* → Custom class
    │        │  │     └─ Add all to CompositeUserGroupSource
    │        │  │
    │        │  └─ YES → Parallel Mode (NEW!)
    │        │     │
    │        │     └─ Create ParallelCompositeUserGroupSource
    │        │        ├─ Parse source list
    │        │        ├─ For each source:
    │        │        │  ├─ Create source instance
    │        │        │  ├─ Get per-source interval
    │        │        │  └─ Add to ParallelCompositeUserGroupSource
    │        │        └─ Return parallel composite
    │        │
    │        └─ Initialize all sources
```

#### Step 10: Initial Sync
```java
LOG.info("Begin: initial load of user/group from source ==> sink");
syncUserGroup();
LOG.info("End: initial load of user/group from source ==> sink");
```

**What happens in syncUserGroup()**:
```java
if (config.isUserSyncEnabled()) {
    ugSource.updateSink(ugSink);
}
```

#### Step 11: Periodic Sync Loop
```java
while (true) {
    Thread.sleep(sleepTimeBetweenCycleInMillis);
    
    if (UserGroupSyncConfig.isUgsyncServiceActive()) {
        LOG.info("Begin: update user/group from source ==> sink");
        syncUserGroup();
        LOG.info("End: update user/group from source ==> sink");
    }
}
```

---

## Multi-Source Execution Flows

### Flow A: Sequential Multi-Source Mode

```
UserGroupSync Thread
    │
    ├─ Initialize Sink (PolicyMgrUserGroupBuilder)
    │
    ├─ Initialize Source (CompositeUserGroupSource)
    │  ├─ Initialize Source 1 (UnixUserGroupBuilder)
    │  ├─ Initialize Source 2 (IndexedLdapUserGroupBuilder index=1)
    │  └─ Initialize Source 3 (IndexedLdapUserGroupBuilder index=2)
    │
    ├─ Initial Sync
    │  └─ CompositeUserGroupSource.updateSink(sink)
    │     ├─ Source 1 syncs → sink
    │     ├─ Source 2 syncs → sink
    │     └─ Source 3 syncs → sink
    │
    └─ Periodic Loop
       └─ Every N milliseconds:
          └─ CompositeUserGroupSource.updateSink(sink)
             ├─ Source 1 syncs → sink
             ├─ Source 2 syncs → sink
             └─ Source 3 syncs → sink
```

**Characteristics**:
- ⏱️ Sources sync **sequentially** (one after another)
- 🔄 All sources use **same sync interval**
- 📊 Total sync time = Sum of all source sync times

### Flow B: Parallel Multi-Source Mode (NEW!)

```
UserGroupSync Thread (Main)
    │
    ├─ Initialize Sink (PolicyMgrUserGroupBuilder)
    │
    ├─ Initialize Source (ParallelCompositeUserGroupSource)
    │  ├─ Initialize Source 1 (UnixUserGroupBuilder)
    │  ├─ Initialize Source 2 (IndexedLdapUserGroupBuilder index=1)
    │  └─ Initialize Source 3 (IndexedLdapUserGroupBuilder index=2)
    │
    ├─ Initial Sync (Starts threads)
    │  └─ ParallelCompositeUserGroupSource.updateSink(sink)
    │     ├─ Create SourceSyncTask 1 (interval: 5 min)
    │     ├─ Create SourceSyncTask 2 (interval: 1 hour)
    │     ├─ Create SourceSyncTask 3 (interval: 2 hours)
    │     ├─ Start Thread 1 → SourceSyncTask 1
    │     ├─ Start Thread 2 → SourceSyncTask 2
    │     └─ Start Thread 3 → SourceSyncTask 3
    │
    └─ Main thread monitors (threads run independently)

Thread 1 (Unix - 5 min interval):
    └─ Loop forever:
       ├─ Source 1.updateSink(sink)
       └─ Sleep(300,000 ms)

Thread 2 (LDAP.1 - 1 hour interval):
    └─ Loop forever:
       ├─ Source 2.updateSink(sink)
       └─ Sleep(3,600,000 ms)

Thread 3 (LDAP.2 - 2 hour interval):
    └─ Loop forever:
       ├─ Source 3.updateSink(sink)
       └─ Sleep(7,200,000 ms)
```

**Characteristics**:
- ⚡ Sources sync **in parallel** (simultaneously)
- 🎯 Each source has **independent sync interval**
- ⏱️ Total sync time = Max of all source sync times

---

## Detailed Component Flow

### 1. Configuration Loading

```
UserGroupSyncConfig.getInstance()
    │
    ├─ Load ranger-ugsync-default.xml (defaults)
    │  └─ XMLUtils.loadConfig(DEFAULT_CONFIG_FILE, properties)
    │
    ├─ Load core-site.xml (Hadoop config)
    │  └─ XMLUtils.loadConfig(CORE_SITE_CONFIG_FILE, properties)
    │
    └─ Load ranger-ugsync-site.xml (site overrides)
       └─ XMLUtils.loadConfig(CONFIG_FILE, properties)
```

**Key Configuration Properties Checked**:
- `ranger.usersync.sync.source.multi.enabled` → Multi-source mode?
- `ranger.usersync.sync.source.parallel.enabled` → Parallel mode?
- `ranger.usersync.sync.source.multi.list` → Which sources?
- `ranger.usersync.sync.source.interval.*` → Per-source intervals

### 2. Source Selection & Creation

```
getUserGroupSource()
    │
    ├─ Check: isMultiSyncSourceEnabled()?
    │  │
    │  ├─ FALSE (Single Source - Existing)
    │  │  └─ getUserGroupSourceClassName()
    │  │     ├─ Read: ranger.usersync.sync.source
    │  │     │  ├─ "unix" → return UGSYNC_SOURCE_CLASS
    │  │     │  └─ "ldap" → return LGSYNC_SOURCE_CLASS
    │  │     │
    │  │     └─ Class.forName(className).newInstance()
    │  │        ├─ UnixUserGroupBuilder
    │  │        ├─ LdapUserGroupBuilder
    │  │        └─ FileSourceUserGroupBuilder
    │  │
    │  └─ TRUE (Multi-Source - NEW!)
    │     └─ getUserGroupSourceMulti()
    │        │
    │        ├─ Read: ranger.usersync.sync.source.multi.list
    │        │  Example: "unix,ldap.1,ldap.2"
    │        │
    │        ├─ Check: isParallelSyncEnabled()?
    │        │  │
    │        │  ├─ FALSE → createSequentialCompositeSource()
    │        │  │  └─ CompositeUserGroupSource
    │        │  │
    │        │  └─ TRUE → createParallelCompositeSource()
    │        │     └─ ParallelCompositeUserGroupSource
    │        │
    │        └─ For each source in list:
    │           ├─ createSourceForType(sourceName)
    │           │  ├─ "unix" → UnixUserGroupBuilder
    │           │  ├─ "ldap" → LdapUserGroupBuilder
    │           │  ├─ "ldap.1" → IndexedLdapUserGroupBuilder(1)
    │           │  ├─ "ldap.2" → IndexedLdapUserGroupBuilder(2)
    │           │  └─ "com.example.*" → Custom class
    │           │
    │           ├─ Get interval: getSyncIntervalForSource(sourceName)
    │           │  └─ Read: ranger.usersync.sync.source.interval.{sourceName}
    │           │
    │           └─ Add to composite source
```

### 3. Source Initialization

#### Single Source:
```
UnixUserGroupBuilder.init()
    ├─ Read Unix-specific config (minUserId, passwordFile, etc.)
    ├─ Initialize data structures
    └─ Ready to sync
```

#### Sequential Multi-Source:
```
CompositeUserGroupSource.init()
    ├─ For each source in list:
    │  ├─ Call source.init()
    │  │  ├─ UnixUserGroupBuilder.init()
    │  │  ├─ IndexedLdapUserGroupBuilder(1).init()
    │  │  │  └─ Creates LdapUserGroupBuilder with ldap.1.* properties
    │  │  └─ IndexedLdapUserGroupBuilder(2).init()
    │  │     └─ Creates LdapUserGroupBuilder with ldap.2.* properties
    │  └─ Log initialization status
    └─ All sources initialized
```

#### Parallel Multi-Source:
```
ParallelCompositeUserGroupSource.init()
    ├─ For each source in list:
    │  ├─ Call source.init() (same as sequential)
    │  └─ Log initialization status
    └─ Set initialized = true
    └─ Threads will be started on first updateSink() call
```

### 4. Sink Initialization

```
PolicyMgrUserGroupBuilder.init()
    ├─ Read Ranger Admin URL
    ├─ Read credentials (username/password or keystore)
    ├─ Initialize REST client
    ├─ Test connection to Ranger Admin
    └─ Ready to receive user/group data
```

### 5. Sync Operation

#### Single Source Sync:
```
UnixUserGroupBuilder.updateSink(sink)
    ├─ Read /etc/passwd and /etc/group
    ├─ Filter users (minUserId)
    ├─ Build user/group maps
    └─ Call sink.addOrUpdateUsersGroups(groups, users, groupUsers)
       └─ PolicyMgrUserGroupBuilder sends to Ranger Admin
```

#### Sequential Multi-Source Sync:
```
CompositeUserGroupSource.updateSink(sink)
    ├─ LOG: "Starting sync from N sources"
    ├─ For each source (in order):
    │  ├─ LOG: "Syncing from source: {}"
    │  ├─ source.updateSink(sink)
    │  │  ├─ UnixUserGroupBuilder reads /etc/passwd
    │  │  │  └─ Sends users to sink
    │  │  ├─ IndexedLdapUserGroupBuilder(1) connects to LDAP server 1
    │  │  │  └─ Sends users to sink
    │  │  └─ IndexedLdapUserGroupBuilder(2) connects to LDAP server 2
    │  │     └─ Sends users to sink
    │  └─ LOG: "Successfully synced from source"
    └─ LOG: "Sync completed. Success: X, Failures: Y"
```

#### Parallel Multi-Source Sync (NEW!):
```
ParallelCompositeUserGroupSource.updateSink(sink)
    │
    ├─ First call: Start threads
    │  └─ startParallelSync()
    │     ├─ Create ExecutorService
    │     ├─ For each source:
    │     │  ├─ Create SourceSyncTask(source, sink, interval)
    │     │  ├─ Create Thread
    │     │  └─ Start thread
    │     └─ LOG: "All N source sync threads started"
    │
    └─ Subsequent calls: Threads already running

Thread 1 (SourceSyncTask for Unix):
    └─ Loop:
       ├─ source.updateSink(sink)
       │  └─ UnixUserGroupBuilder reads /etc/passwd → sends to sink
       ├─ Update metrics (syncCount, lastSyncTime)
       └─ Sleep(300,000 ms) // 5 minutes

Thread 2 (SourceSyncTask for LDAP.1):
    └─ Loop:
       ├─ source.updateSink(sink)
       │  └─ IndexedLdapUserGroupBuilder(1) connects to LDAP → sends to sink
       ├─ Update metrics
       └─ Sleep(3,600,000 ms) // 1 hour

Thread 3 (SourceSyncTask for LDAP.2):
    └─ Loop:
       ├─ source.updateSink(sink)
       │  └─ IndexedLdapUserGroupBuilder(2) connects to LDAP → sends to sink
       ├─ Update metrics
       └─ Sleep(7,200,000 ms) // 2 hours
```

---

## Data Flow Through the System

### User/Group Data Journey

```
┌──────────────────┐
│ 1. DATA SOURCES  │
└────────┬─────────┘
         │
    ┌────┴────┬────────┬─────────┐
    │         │        │         │
┌───▼──┐  ┌──▼───┐ ┌──▼────┐ ┌──▼────┐
│ Unix │  │LDAP.1│ │LDAP.2 │ │ File  │
│/etc/ │  │Server│ │Server │ │CSV/   │
│passwd│  │  1   │ │  2    │ │JSON   │
└───┬──┘  └──┬───┘ └──┬────┘ └──┬────┘
    │        │        │         │
    │        │        │         │
┌───▼────────▼────────▼─────────▼──┐
│ 2. SOURCE BUILDERS                │
│ - UnixUserGroupBuilder            │
│ - IndexedLdapUserGroupBuilder(1)  │
│ - IndexedLdapUserGroupBuilder(2)  │
│ - FileSourceUserGroupBuilder      │
│                                   │
│ Each reads and transforms to:    │
│ - Map<String, Map> sourceUsers    │
│ - Map<String, Map> sourceGroups   │
│ - Map<String, Set> groupUsers     │
└───────────────┬───────────────────┘
                │
┌───────────────▼───────────────────┐
│ 3. COMPOSITE SOURCE (Optional)    │
│ - CompositeUserGroupSource OR     │
│ - ParallelCompositeUserGroupSource│
│                                   │
│ Merges/coordinates sources        │
└───────────────┬───────────────────┘
                │
┌───────────────▼───────────────────┐
│ 4. SINK                           │
│ PolicyMgrUserGroupBuilder         │
│                                   │
│ - Receives user/group data        │
│ - Transforms to Ranger format     │
│ - Batches for API calls           │
└───────────────┬───────────────────┘
                │
┌───────────────▼───────────────────┐
│ 5. RANGER ADMIN (via REST API)   │
│                                   │
│ POST /service/xusers/secure/      │
│      users                        │
│ POST /service/xusers/secure/      │
│      groups                       │
│                                   │
│ Users/Groups stored in database   │
└───────────────────────────────────┘
```

---

## IndexedLdapUserGroupBuilder Flow

### How Multiple LDAP Sources Work

```
IndexedLdapUserGroupBuilder(index=1)
    │
    ├─ Constructor
    │  ├─ Store index = 1
    │  └─ Get reference to global properties
    │
    ├─ init()
    │  ├─ Read indexed properties:
    │  │  ├─ ranger.usersync.ldap.1.url
    │  │  ├─ ranger.usersync.ldap.1.binddn
    │  │  ├─ ranger.usersync.ldap.1.ldapbindpassword
    │  │  └─ ... all other ldap.1.* properties
    │  │
    │  ├─ Map indexed → non-indexed:
    │  │  ├─ ldap.1.url → ldap.url
    │  │  ├─ ldap.1.binddn → ldap.binddn
    │  │  └─ ... (temporarily)
    │  │
    │  ├─ Create LdapUserGroupBuilder
    │  └─ Call LdapUserGroupBuilder.init()
    │     └─ Connects to LDAP server using mapped properties
    │
    └─ updateSink(sink)
       ├─ Map indexed → non-indexed (temporarily)
       ├─ Call LdapUserGroupBuilder.updateSink(sink)
       │  ├─ Search LDAP for users
       │  ├─ Search LDAP for groups
       │  └─ Build user/group maps
       ├─ Restore original properties
       └─ Return
```

**Why this approach?**
- ✅ Reuses existing `LdapUserGroupBuilder` (no duplication)
- ✅ Each indexed source gets its own configuration
- ✅ Clean separation of concerns
- ✅ No modifications to `LdapUserGroupBuilder` needed

---

## HA (High Availability) Integration

### HA Flow

```
Cluster with 2 UserSync Nodes
    │
    ├─ Node 1 (Active)
    │  └─ UserSyncHAInitializerImpl.isActive() → TRUE
    │     └─ Performs sync operations
    │
    └─ Node 2 (Passive)
       └─ UserSyncHAInitializerImpl.isActive() → FALSE
          └─ Sleeps, doesn't sync (waits to become active)
```

**HA Check in Code**:
```java
if (UserGroupSyncConfig.isUgsyncServiceActive()) {
    // This node is active - perform sync
    ugSource.updateSink(ugSink);
} else {
    // This node is passive - skip sync
    LOG.debug("Running in passive mode");
}
```

**HA works with all modes**:
- ✅ Single source
- ✅ Multi-source sequential
- ✅ Multi-source parallel

---

## Key Methods & Call Chains

### Chain 1: Service Start → UserSync

```
service ranger-usersync start
    ↓
/etc/init.d/ranger-usersync start
    ↓
/usr/bin/ranger-usersync start
    ↓
ranger-usersync-services.sh START
    ↓
java ... org.apache.ranger.authentication.UnixAuthenticationService -enableUnixAuth
    ↓
UnixAuthenticationService.main(args)
    ↓
UnixAuthenticationService.run()
    ↓
startUnixUserGroupSyncProcess()
    ↓
new Thread(new UserGroupSync()).start()
    ↓
UserGroupSync.run()
```

### Chain 2: Configuration → Source Selection

```
UserGroupSyncConfig.getInstance()
    ↓
init() // Loads XML configs
    ↓
getUserGroupSource()
    ↓
├─ Single: Class.forName(className).newInstance()
│  └─ UnixUserGroupBuilder | LdapUserGroupBuilder | FileSourceUserGroupBuilder
│
└─ Multi: getUserGroupSourceMulti()
   ├─ Sequential: createSequentialCompositeSource()
   │  └─ CompositeUserGroupSource + sources
   │
   └─ Parallel: createParallelCompositeSource()
      └─ ParallelCompositeUserGroupSource + sources + intervals
```

### Chain 3: Sync Operation

**Sequential Multi-Source**:
```
UserGroupSync.syncUserGroup()
    ↓
ugSource.updateSink(ugSink)
    ↓
CompositeUserGroupSource.updateSink(sink)
    ↓
├─ source1.updateSink(sink)
│  └─ UnixUserGroupBuilder.updateSink()
│     └─ sink.addOrUpdateUsersGroups(users, groups, memberships)
│
├─ source2.updateSink(sink)
│  └─ IndexedLdapUserGroupBuilder(1).updateSink()
│     └─ LdapUserGroupBuilder.updateSink()
│        └─ sink.addOrUpdateUsersGroups(users, groups, memberships)
│
└─ source3.updateSink(sink)
   └─ IndexedLdapUserGroupBuilder(2).updateSink()
      └─ LdapUserGroupBuilder.updateSink()
         └─ sink.addOrUpdateUsersGroups(users, groups, memberships)
```

**Parallel Multi-Source**:
```
UserGroupSync.syncUserGroup()
    ↓
ugSource.updateSink(ugSink)
    ↓
ParallelCompositeUserGroupSource.updateSink(sink)
    ↓
Starts/manages threads (only once)
    ↓
├─ Thread 1: SourceSyncTask("unix")
│  └─ Loop:
│     ├─ source.updateSink(sink)
│     └─ sleep(300,000)
│
├─ Thread 2: SourceSyncTask("ldap.1")
│  └─ Loop:
│     ├─ source.updateSink(sink)
│     └─ sleep(3,600,000)
│
└─ Thread 3: SourceSyncTask("ldap.2")
   └─ Loop:
      ├─ source.updateSink(sink)
      └─ sleep(7,200,000)
```

### Chain 4: Data to Ranger Admin

```
PolicyMgrUserGroupBuilder.addOrUpdateUsersGroups()
    ↓
RangerUgSyncRESTClient.addOrUpdateUsersGroups()
    ↓
Batch users/groups into chunks (maxRecordsPerAPICall)
    ↓
For each batch:
    ├─ POST /service/xusers/secure/users
    │  └─ Ranger Admin receives user list
    │     └─ Stores in database
    │
    └─ POST /service/xusers/secure/groups
       └─ Ranger Admin receives group list
          └─ Stores in database
```

---

## Thread Model

### Single Source Mode
```
Main JVM Process
    ├─ Main Thread (UnixAuthenticationService)
    ├─ UnixUserSyncThread (UserGroupSync.run())
    └─ UserSyncMetricsThread (if enabled)
```

### Sequential Multi-Source Mode
```
Main JVM Process
    ├─ Main Thread (UnixAuthenticationService)
    ├─ UnixUserSyncThread (UserGroupSync.run())
    │  └─ Uses CompositeUserGroupSource (sequential)
    └─ UserSyncMetricsThread (if enabled)
```

### Parallel Multi-Source Mode (NEW!)
```
Main JVM Process
    ├─ Main Thread (UnixAuthenticationService)
    ├─ UnixUserSyncThread (UserGroupSync.run())
    │  └─ Uses ParallelCompositeUserGroupSource
    │     ├─ Creates and manages source threads
    │     └─ Monitors thread health
    ├─ RangerUserSync-unix (SourceSyncTask)
    ├─ RangerUserSync-ldap.1 (SourceSyncTask)
    ├─ RangerUserSync-ldap.2 (SourceSyncTask)
    └─ UserSyncMetricsThread (if enabled)
```

---

## Logging Flow

### Log Statements You'll See

#### 1. Service Startup
```
INFO: Starting User Sync Service!
INFO: Enabling Unix Auth Service! (if -enableUnixAuth)
INFO: UnixUserSyncThread started
```

#### 2. Configuration Loading
```
INFO: Configuring multi-sync source with: [unix, ldap.1, ldap.2] (parallel: true)
INFO: Adding parallel source: unix with interval: 300000ms
INFO: Adding parallel source: ldap.1 with interval: 3600000ms
```

#### 3. Initialization
```
INFO: initializing sink: org.apache.ranger.unixusersync.process.PolicyMgrUserGroupBuilder
INFO: initializing source: org.apache.ranger.usergroupsync.ParallelCompositeUserGroupSource
INFO: Initializing 3 sync sources for parallel execution
INFO: Successfully initialized source: unix (org.apache.ranger.unixusersync.process.UnixUserGroupBuilder)
```

#### 4. Sync Operations (Sequential)
```
INFO: Begin: initial load of user/group from source ==> sink
INFO: Starting sync from 3 sources
INFO: Syncing from source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
INFO: Successfully synced from source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
INFO: Sync completed. Success: 3, Failures: 0
INFO: End: initial load of user/group from source ==> sink
```

#### 5. Sync Operations (Parallel)
```
INFO: Starting parallel sync for 3 sources
INFO: Started sync thread for source: unix (interval: 300000ms)
INFO: Starting sync task for source: unix (interval: 300000ms)
INFO: Successfully synced source: unix (duration: 1234ms, total syncs: 1)
INFO: Starting sync task for source: ldap.1 (interval: 3600000ms)
INFO: Successfully synced source: ldap.1 (duration: 5678ms, total syncs: 1)
```

---

## Configuration Files Flow

### Startup Configuration Chain

```
1. Setup Phase (one-time):
   install.properties
       ↓
   setup.py
       ↓
   Generates: ranger-ugsync-site.xml
       ↓
   Copies to: $RANGER_HOME/usersync/conf/

2. Runtime Phase (every start):
   UserGroupSyncConfig.init()
       ↓
   Loads in order:
       ├─ ranger-ugsync-default.xml (from JAR)
       ├─ core-site.xml (Hadoop config)
       └─ ranger-ugsync-site.xml (site config)
       ↓
   Merged properties used by UserSync
```

---

## Error Handling Flow

### Initialization Errors

```
UserGroupSync.run()
    ├─ Try to initialize
    │  ├─ Initialize sink
    │  ├─ Initialize source
    │  └─ Perform initial sync
    │
    ├─ On error:
    │  ├─ LOG.error("Failed to initialize...")
    │  ├─ Sleep(sleepTimeBetweenCycleInMillis)
    │  └─ Retry (stays in initPending loop)
    │
    └─ Success:
       └─ Exit init loop, enter periodic sync loop
```

### Sync Errors (Sequential)

```
CompositeUserGroupSource.updateSink()
    ├─ For each source:
    │  ├─ Try: source.updateSink(sink)
    │  ├─ Success: successCount++
    │  └─ Error:
    │     ├─ failureCount++
    │     ├─ LOG.error("Failed to sync...")
    │     └─ Continue with next source (don't stop)
    │
    └─ After all sources:
       ├─ LOG.info("Sync completed. Success: X, Failures: Y")
       └─ If all failed: throw Exception
```

### Sync Errors (Parallel)

```
SourceSyncTask.performSync()
    ├─ Try: source.updateSink(sink)
    │
    ├─ Success:
    │  ├─ syncCount++
    │  ├─ lastSyncTime = now()
    │  └─ LOG.info("Successfully synced...")
    │
    └─ Error:
       ├─ failureCount++
       ├─ LOG.error("Failed to sync...")
       └─ Continue (next sync cycle will retry)
```

---

## Quick Reference: Key Classes

| Class | Purpose | Location |
|-------|---------|----------|
| `UnixAuthenticationService` | Service wrapper & entry point | unixauthservice/ |
| `UserGroupSync` | Main sync orchestrator | ugsync/.../usergroupsync/ |
| `UserGroupSyncConfig` | Configuration manager | ugsync/.../config/ |
| `UserGroupSource` | Interface for sources | ugsync/.../usergroupsync/ |
| `UserGroupSink` | Interface for sinks | ugsync/.../usergroupsync/ |
| `UnixUserGroupBuilder` | Unix source implementation | ugsync/.../process/ |
| `LdapUserGroupBuilder` | LDAP source implementation | ugsync/.../ldapusersync/ |
| `FileSourceUserGroupBuilder` | File source implementation | ugsync/.../process/ |
| `CompositeUserGroupSource` | Sequential multi-source (NEW!) | ugsync/.../usergroupsync/ |
| `ParallelCompositeUserGroupSource` | Parallel multi-source (NEW!) | ugsync/.../usergroupsync/ |
| `IndexedLdapUserGroupBuilder` | Indexed LDAP wrapper (NEW!) | ugsync/.../ldapusersync/ |
| `SourceSyncTask` | Per-source thread task (NEW!) | ugsync/.../usergroupsync/ |
| `PolicyMgrUserGroupBuilder` | Ranger Admin sink | ugsync/.../process/ |

---

## Summary: Understanding the Flow

### To Understand the Full Flow, Follow This Path:

1. **Start Here**: `UnixAuthenticationService.main()` 
   - Service entry point

2. **Then**: `UnixAuthenticationService.startUnixUserGroupSyncProcess()`
   - Creates UserSync thread

3. **Then**: `UserGroupSync.run()`
   - Main sync loop

4. **Then**: `UserGroupSyncConfig.getUserGroupSource()`
   - **THIS IS WHERE MULTI-SOURCE LOGIC LIVES**
   - Decides single vs multi, sequential vs parallel

5. **Then**: Based on configuration:
   - Sequential: `CompositeUserGroupSource.updateSink()`
   - Parallel: `ParallelCompositeUserGroupSource.updateSink()`

6. **Then**: Each source:
   - `UnixUserGroupBuilder.updateSink()`
   - `LdapUserGroupBuilder.updateSink()` (via IndexedLdapUserGroupBuilder)
   - etc.

7. **Finally**: `PolicyMgrUserGroupBuilder.addOrUpdateUsersGroups()`
   - Sends to Ranger Admin

### Debug the Flow

To trace execution, enable DEBUG logging and watch for:
```
DEBUG: Sleeping for [X] milliSeconds
INFO: initializing sink: ...
INFO: initializing source: ...
INFO: Configuring multi-sync source with: ...
INFO: Starting sync from N sources
INFO: Successfully synced from source: ...
```

---

## Quick Navigation Guide

**Want to understand...**

- **How UserSync starts?** → Read `UnixAuthenticationService.java` lines 94-122
- **Main sync loop?** → Read `UserGroupSync.java` lines 32-115
- **How sources are chosen?** → Read `UserGroupSyncConfig.java` lines 474-587
- **Sequential multi-source?** → Read `CompositeUserGroupSource.java`
- **Parallel multi-source?** → Read `ParallelCompositeUserGroupSource.java`
- **How Unix sync works?** → Read `UnixUserGroupBuilder.java`
- **How LDAP sync works?** → Read `LdapUserGroupBuilder.java`
- **How data reaches Ranger?** → Read `PolicyMgrUserGroupBuilder.java`

---

## Conclusion

The UserSync process has **one primary entry point** (`UnixAuthenticationService.main()`) that:
1. Starts the main sync thread (`UserGroupSync`)
2. Loads configuration
3. Determines sync mode (single/multi/parallel)
4. Creates appropriate source(s)
5. Runs periodic sync cycles
6. Sends data to Ranger Admin

The **new multi-source functionality integrates seamlessly** at the source selection step (`getUserGroupSource()`), making it completely transparent to the rest of the system while adding powerful new capabilities.


