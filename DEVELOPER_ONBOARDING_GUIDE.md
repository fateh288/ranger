# Developer Onboarding Guide: Apache Ranger UserSync Multi-Source Implementation

## Welcome!

This guide helps you quickly understand the Apache Ranger UserSync codebase, specifically the new multi-source sync functionality.

---

## 🎯 Start Here: Entry Points

### 1. **Main Entry Point** (What gets executed)
📁 **File**: `unixauthservice/src/main/java/org/apache/ranger/authentication/UnixAuthenticationService.java`

```java
public static void main(String[] args) {
    UnixAuthenticationService service = new UnixAuthenticationService();
    service.run();
}
```

**What it does**: Service wrapper that starts UserSync thread

### 2. **Core Sync Logic** (The heart of UserSync)
📁 **File**: `ugsync/src/main/java/org/apache/ranger/usergroupsync/UserGroupSync.java`

```java
public void run() {
    // Phase 1: Initialize sink and source
    ugSink = UserGroupSyncConfig.getInstance().getUserGroupSink();
    ugSource = UserGroupSyncConfig.getInstance().getUserGroupSource(); // ← Multi-source logic here!
    
    // Phase 2: Periodic sync loop
    while (true) {
        Thread.sleep(interval);
        syncUserGroup(); // ← Calls ugSource.updateSink(ugSink)
    }
}
```

**What it does**: Orchestrates the sync process

### 3. **Configuration** (Where decisions are made)
📁 **File**: `ugsync/src/main/java/org/apache/ranger/unixusersync/config/UserGroupSyncConfig.java`

```java
public UserGroupSource getUserGroupSource() throws Throwable {
    if (isMultiSyncSourceEnabled()) {  // ← Check multi-source flag
        return getUserGroupSourceMulti(); // ← Multi-source logic
    }
    // Original single-source logic
}
```

**What it does**: Decides which source(s) to use based on configuration

---

## 🏗️ Architecture: 5 Key Layers

### Layer 1: Service Wrapper
- `UnixAuthenticationService` - Starts everything
- Handles Unix authentication (optional)
- Manages HA (High Availability)

### Layer 2: Sync Orchestrator
- `UserGroupSync` - Main sync loop
- Calls source → sink
- Handles retries and errors

### Layer 3: Sources (Where data comes from)
- `UserGroupSource` (interface)
- Implementations:
  - `UnixUserGroupBuilder` - Reads /etc/passwd
  - `LdapUserGroupBuilder` - Connects to LDAP
  - `FileSourceUserGroupBuilder` - Reads CSV/JSON
  - **NEW**: `CompositeUserGroupSource` - Multiple sources (sequential)
  - **NEW**: `ParallelCompositeUserGroupSource` - Multiple sources (parallel)
  - **NEW**: `IndexedLdapUserGroupBuilder` - LDAP with index

### Layer 4: Sink (Where data goes)
- `UserGroupSink` (interface)
- Implementation:
  - `PolicyMgrUserGroupBuilder` - Sends to Ranger Admin

### Layer 5: Transport
- `RangerUgSyncRESTClient` - HTTP/REST client
- Sends data to Ranger Admin REST API

---

## 📂 Code Organization

### Directory Structure
```
ranger/
├── unixauthservice/          # Service wrapper
│   └── src/main/java/org/apache/ranger/authentication/
│       └── UnixAuthenticationService.java
│
└── ugsync/                   # Main UserSync code
    └── src/main/java/org/apache/ranger/
        ├── usergroupsync/              # Core interfaces & orchestration
        │   ├── UserGroupSync.java      # Main sync loop
        │   ├── UserGroupSource.java    # Source interface
        │   ├── UserGroupSink.java      # Sink interface
        │   ├── AbstractUserGroupSource.java
        │   │
        │   ├── CompositeUserGroupSource.java         # NEW! Sequential multi
        │   ├── ParallelCompositeUserGroupSource.java # NEW! Parallel multi
        │   └── SourceSyncTask.java                   # NEW! Per-source thread
        │
        ├── unixusersync/
        │   ├── config/
        │   │   └── UserGroupSyncConfig.java  # Configuration manager
        │   │
        │   └── process/
        │       ├── UnixUserGroupBuilder.java       # Unix source
        │       ├── FileSourceUserGroupBuilder.java # File source
        │       └── PolicyMgrUserGroupBuilder.java  # Sink implementation
        │
        └── ldapusersync/
            └── process/
                ├── LdapUserGroupBuilder.java        # LDAP source
                └── IndexedLdapUserGroupBuilder.java # NEW! Multi-LDAP wrapper
```

---

## 🔍 Key Concepts

### Concept 1: Source
**What**: Reads user/group data from somewhere  
**Interface**: `UserGroupSource`  
**Methods**:
- `init()` - Initialize connection/resources
- `isChanged()` - Check if data changed since last sync
- `updateSink(sink)` - Read data and send to sink

**Implementations**:
- Unix: Reads `/etc/passwd` and `/etc/group`
- LDAP: Connects to LDAP/AD server
- File: Reads CSV or JSON file
- Composite: Coordinates multiple sources

### Concept 2: Sink
**What**: Receives user/group data and sends to destination  
**Interface**: `UserGroupSink`  
**Methods**:
- `init()` - Initialize connection to Ranger Admin
- `addOrUpdateUsersGroups()` - Receive and process user/group data
- `postUserGroupAuditInfo()` - Post audit information

**Implementation**:
- `PolicyMgrUserGroupBuilder` - Sends to Ranger Admin via REST

### Concept 3: Composite Pattern
**What**: Treats multiple sources as a single source  
**Classes**:
- `CompositeUserGroupSource` - Sequential execution
- `ParallelCompositeUserGroupSource` - Parallel execution

**Why**: Allows `UserGroupSync` to work unchanged with single or multiple sources

### Concept 4: Indexed LDAP
**What**: Wrapper that allows multiple LDAP sources  
**How**: Maps `ldap.1.*` properties to `ldap.*` properties  
**Example**:
```
ldap.1.url → ldap.url (during source 1 init/sync)
ldap.2.url → ldap.url (during source 2 init/sync)
```

---

## 💡 How to Make Changes

### Adding a New Source Type

1. **Create source class** implementing `UserGroupSource`:
```java
public class CustomUserGroupBuilder extends AbstractUserGroupSource 
                                    implements UserGroupSource {
    @Override
    public void init() throws Throwable {
        // Initialize your source
    }
    
    @Override
    public boolean isChanged() {
        // Check if data changed
    }
    
    @Override
    public void updateSink(UserGroupSink sink) throws Throwable {
        // Read data and send to sink
        Map<String, Map<String, String>> users = readUsers();
        Map<String, Map<String, String>> groups = readGroups();
        Map<String, Set<String>> groupUsers = readGroupMemberships();
        
        sink.addOrUpdateUsersGroups(groups, users, groupUsers, computeDeletes);
    }
}
```

2. **Use in configuration**:
```xml
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,com.example.CustomUserGroupBuilder</value>
</property>
```

### Modifying Sync Logic

**Sequential sync**: Edit `CompositeUserGroupSource.updateSink()`  
**Parallel sync**: Edit `SourceSyncTask.performSync()`  
**Source selection**: Edit `UserGroupSyncConfig.getUserGroupSourceMulti()`

### Adding Configuration Properties

1. **Add constant** in `UserGroupSyncConfig.java`:
```java
private static final String MY_NEW_PROPERTY = "ranger.usersync.my.new.property";
```

2. **Add getter method**:
```java
public String getMyNewProperty() {
    return prop.getProperty(MY_NEW_PROPERTY);
}
```

3. **Use in your code**:
```java
String value = UserGroupSyncConfig.getInstance().getMyNewProperty();
```

---

## 🧪 Testing Your Changes

### Run Specific Tests
```bash
cd ugsync

# Unit tests (fast)
mvn test -Dtest=TestCompositeUserGroupSource

# Configuration tests
mvn test -Dtest=TestConfigurationScenarios

# All multi-source tests
mvn test -Dtest=Test*Multi*,Test*Composite*
```

### Add Your Own Test
```java
@Test
public void testMyNewFeature() throws Throwable {
    // Arrange
    CompositeUserGroupSource source = new CompositeUserGroupSource();
    MockUserGroupSink sink = new MockUserGroupSink();
    
    // Act
    source.init();
    source.updateSink(sink);
    
    // Assert
    assertTrue(sink.getUserCount() > 0);
}
```

---

## 🐛 Debugging Guide

### Enable Debug Logging
Edit `logback.xml`:
```xml
<logger name="org.apache.ranger.usergroupsync" level="debug"/>
<logger name="org.apache.ranger.ldapusersync" level="debug"/>
<logger name="org.apache.ranger.unixusersync" level="debug"/>
```

### Key Log Points
```java
// In getUserGroupSource()
LOG.info("Configuring multi-sync source with: {} (parallel: {})", sources, parallelEnabled);

// In CompositeUserGroupSource
LOG.info("Starting sync from {} sources", sources.size());
LOG.info("Successfully synced from source: {}", source.getClass().getName());

// In SourceSyncTask
LOG.info("Successfully synced source: {} (duration: {}ms, total syncs: {})", 
         sourceName, duration, syncCount.get());
```

### Set Breakpoints Here
1. `UserGroupSyncConfig.getUserGroupSource()` - See source selection
2. `CompositeUserGroupSource.updateSink()` - See sequential sync
3. `SourceSyncTask.performSync()` - See parallel sync
4. `PolicyMgrUserGroupBuilder.addOrUpdateUsersGroups()` - See data being sent

---

## 📚 Code Reading Path

### Path 1: Understand Basic Flow (30 minutes)
1. Read `UserGroupSync.java` (125 lines)
2. Read `UserGroupSource.java` interface (28 lines)
3. Read `UnixUserGroupBuilder.java` constructor and init() (50 lines)
4. Read `PolicyMgrUserGroupBuilder.java` main methods (100 lines)

### Path 2: Understand Multi-Source (45 minutes)
1. Read `UserGroupSyncConfig.getUserGroupSource()` method
2. Read `CompositeUserGroupSource.java` (130 lines)
3. Read `IndexedLdapUserGroupBuilder.java` (210 lines)
4. Read `MULTI_SYNC_SOURCE_README.md`

### Path 3: Understand Parallel Execution (30 minutes)
1. Read `ParallelCompositeUserGroupSource.java` (260 lines)
2. Read `SourceSyncTask.java` (180 lines)
3. Read `PARALLEL_SYNC_IMPLEMENTATION.md`

### Path 4: Understand Configuration (20 minutes)
1. Read `UserGroupSyncConfig.java` methods:
   - `isMultiSyncSourceEnabled()`
   - `isParallelSyncEnabled()`
   - `getMultiSyncSources()`
   - `getSyncIntervalForSource()`
2. Look at example configs in `conf-examples/`

**Total Reading Time**: ~2 hours for full understanding

---

## 🎓 Learning Checklist

After reading the code, you should be able to answer:

- [ ] What is the main entry point?
- [ ] How are sources selected?
- [ ] What's the difference between sequential and parallel mode?
- [ ] How do indexed LDAP sources work?
- [ ] How is data sent to Ranger Admin?
- [ ] How does HA (High Availability) work?
- [ ] What happens when a source fails?
- [ ] How are per-source intervals configured?
- [ ] How do threads work in parallel mode?
- [ ] Where is configuration loaded from?

---

## 🚀 Quick Start for Developers

### 1. Build the Code
```bash
cd ranger/ugsync
mvn clean install
```

### 2. Run Tests
```bash
mvn test
```

### 3. Run UserSync Locally (for testing)
```bash
# Set classpath
export CP="target/classes:lib/*:conf"

# Run directly
java -cp $CP org.apache.ranger.usergroupsync.UserGroupSync
```

### 4. Test with Configuration
```bash
# Copy example config
cp conf-examples/ranger-ugsync-parallel-example.xml conf/ranger-ugsync-site.xml

# Edit configuration
vi conf/ranger-ugsync-site.xml

# Run
java -Dlogback.configurationFile=conf/logback.xml \
     -cp $CP \
     org.apache.ranger.usergroupsync.UserGroupSync
```

---

## 📖 Documentation Guide

### For Understanding Flow
1. **Read First**: `USERSYNC_FLOW_GUIDE.md`
   - Complete flow explanation
   - Entry points
   - Step-by-step execution

2. **Then Read**: `USERSYNC_ARCHITECTURE_DIAGRAMS.md`
   - Visual diagrams
   - Thread models
   - Data flow

### For Implementation Details
1. **Multi-Source**: `MULTI_SYNC_SOURCE_README.md`
2. **Multiple LDAP**: `MULTIPLE_LDAP_SOURCES.md`
3. **Parallel Execution**: `PARALLEL_SYNC_IMPLEMENTATION.md`

### For Quick Reference
1. **Quick Start**: `QUICK_START_MULTI_SYNC.md`
2. **Examples**: `conf-examples/` directory

### For Complete Overview
1. **Summary**: `COMPLETE_IMPLEMENTATION_SUMMARY.md`
2. **Tests**: `FINAL_TEST_SUMMARY.md`

---

## 🎯 Common Development Tasks

### Task 1: Add a New Configuration Property

**File**: `UserGroupSyncConfig.java`

```java
// 1. Add constant
private static final String MY_PROPERTY = "ranger.usersync.my.property";

// 2. Add getter
public String getMyProperty() {
    return prop.getProperty(MY_PROPERTY);
}

// 3. Use it
String value = UserGroupSyncConfig.getInstance().getMyProperty();
```

### Task 2: Modify Sync Behavior

**File**: `CompositeUserGroupSource.java` or `ParallelCompositeUserGroupSource.java`

```java
@Override
public void updateSink(UserGroupSink sink) throws Throwable {
    // Add your logic here
    // Example: Pre-sync validation
    validateSources();
    
    // Original sync logic
    for (UserGroupSource source : sources) {
        source.updateSink(sink);
    }
    
    // Example: Post-sync cleanup
    cleanupResources();
}
```

### Task 3: Add a New Source

See "Adding a New Source Type" section above.

### Task 4: Modify Thread Behavior

**File**: `SourceSyncTask.java`

```java
private void performSync() {
    // Add your logic
    // Example: Rate limiting
    if (shouldThrottle()) {
        Thread.sleep(throttleDelay);
    }
    
    // Original sync
    source.updateSink(sink);
}
```

---

## 🔧 Useful Code Snippets

### Get Current Configuration
```java
UserGroupSyncConfig config = UserGroupSyncConfig.getInstance();
boolean multiEnabled = config.isMultiSyncSourceEnabled();
boolean parallelEnabled = config.isParallelSyncEnabled();
List<String> sources = config.getMultiSyncSources();
```

### Create a Source Programmatically
```java
// Unix source
UnixUserGroupBuilder unixSource = new UnixUserGroupBuilder();
unixSource.init();

// LDAP source
LdapUserGroupBuilder ldapSource = new LdapUserGroupBuilder();
ldapSource.init();

// Composite
CompositeUserGroupSource composite = new CompositeUserGroupSource();
composite.addSource(unixSource);
composite.addSource(ldapSource);
composite.init();
```

### Monitor Parallel Execution
```java
ParallelCompositeUserGroupSource parallel = 
    (ParallelCompositeUserGroupSource) source;

Map<String, String> status = parallel.getStatus();
for (Map.Entry<String, String> entry : status.entrySet()) {
    LOG.info("Source: {}, Status: {}", entry.getKey(), entry.getValue());
}

SourceSyncTask task = parallel.getTask("ldap.1");
LOG.info("Sync count: {}", task.getSyncCount());
LOG.info("Failure count: {}", task.getFailureCount());
```

---

## 🎨 Design Patterns Used

### 1. **Composite Pattern**
**Where**: `CompositeUserGroupSource`, `ParallelCompositeUserGroupSource`  
**Why**: Treat multiple sources as a single source  
**Benefit**: UserGroupSync doesn't know/care about multiple sources

### 2. **Strategy Pattern**
**Where**: `UserGroupSource` interface with multiple implementations  
**Why**: Swap source implementations at runtime  
**Benefit**: Easy to add new source types

### 3. **Singleton Pattern**
**Where**: `UserGroupSyncConfig`  
**Why**: Global configuration access  
**Benefit**: Consistent config across all components

### 4. **Template Method Pattern**
**Where**: `AbstractUserGroupSource`  
**Why**: Common functionality for all sources  
**Benefit**: Name mapping logic reused

### 5. **Wrapper/Decorator Pattern**
**Where**: `IndexedLdapUserGroupBuilder`  
**Why**: Add indexed property support without modifying LdapUserGroupBuilder  
**Benefit**: Clean separation, no source code changes needed

---

## 🚦 Common Pitfalls & Solutions

### Pitfall 1: FileSourceUserGroupBuilder and Shared Config
**Problem**: Multiple file sources share same config property  
**Solution**: Use anonymous inner classes to override init():
```java
FileSourceUserGroupBuilder source1 = new FileSourceUserGroupBuilder() {
    @Override
    public void init() throws Throwable {
        Properties props = UserGroupSyncConfig.getInstance().getProperties();
        props.setProperty(UGSYNC_SOURCE_FILE_PROC, "file1.csv");
        super.init();
    }
};
```

### Pitfall 2: Thread Cleanup
**Problem**: Parallel tests leave threads running  
**Solution**: Always shutdown in @After:
```java
@After
public void tearDown() {
    if (parallelSource != null) {
        parallelSource.shutdown();
    }
}
```

### Pitfall 3: Property Collision in Indexed LDAP
**Problem**: Multiple indexed LDAP sources accessing properties concurrently  
**Solution**: `IndexedLdapUserGroupBuilder` saves/restores properties around each operation

---

## 📊 Metrics & Monitoring

### Available Metrics (Parallel Mode)
```java
SourceSyncTask task = parallelSource.getTask("ldap.1");

long syncCount = task.getSyncCount();       // Total successful syncs
long failureCount = task.getFailureCount(); // Total failures
long lastSyncTime = task.getLastSyncTime(); // Timestamp of last sync
long interval = task.getSyncIntervalMs();   // Configured interval
boolean running = task.isRunning();         // Is thread active?
```

### Add Custom Metrics
```java
public class MySourceSyncTask extends SourceSyncTask {
    private AtomicLong totalDuration = new AtomicLong(0);
    
    @Override
    private void performSync() {
        long start = System.currentTimeMillis();
        super.performSync();
        long duration = System.currentTimeMillis() - start;
        totalDuration.addAndGet(duration);
    }
    
    public long getAverageDuration() {
        return totalDuration.get() / getSyncCount();
    }
}
```

---

## 🔑 Key Files Reference

### Must Read (Core Understanding)
1. `UserGroupSync.java` - 125 lines ⭐⭐⭐
2. `UserGroupSyncConfig.java` (lines 474-587) - Source selection ⭐⭐⭐
3. `CompositeUserGroupSource.java` - 130 lines ⭐⭐⭐
4. `ParallelCompositeUserGroupSource.java` - 260 lines ⭐⭐

### Important (Detailed Understanding)
5. `UnixAuthenticationService.java` - Service wrapper ⭐⭐
6. `SourceSyncTask.java` - Per-source threading ⭐⭐
7. `IndexedLdapUserGroupBuilder.java` - LDAP indexing ⭐⭐
8. `PolicyMgrUserGroupBuilder.java` - Sink implementation ⭐

### Reference (As Needed)
9. `UnixUserGroupBuilder.java` - Unix source
10. `LdapUserGroupBuilder.java` - LDAP source
11. `FileSourceUserGroupBuilder.java` - File source

---

## 🎯 Developer Checklist

Before committing changes:
- [ ] Code compiles: `mvn clean compile`
- [ ] Tests pass: `mvn test -Dtest=Test*Multi*,Test*Composite*`
- [ ] No new linter warnings: Check IDE
- [ ] Updated documentation if API changed
- [ ] Added tests for new functionality
- [ ] Verified backward compatibility
- [ ] Tested with sample configuration

---

## 💬 Getting Help

### Code Navigation
- Start at entry point: `UnixAuthenticationService.main()`
- Follow call chain with your IDE
- Use "Find Usages" to see where methods are called
- Use "Go to Implementation" to see concrete classes

### Understanding Flow
1. Read `USERSYNC_FLOW_GUIDE.md`
2. Look at diagrams in `USERSYNC_ARCHITECTURE_DIAGRAMS.md`
3. Run with DEBUG logging enabled
4. Set breakpoints and step through

### Configuration
1. See examples in `conf-examples/`
2. Read property definitions in `UserGroupSyncConfig.java`
3. Check `QUICK_START_MULTI_SYNC.md`

---

## 🎉 You're Ready!

After reading this guide, you should be able to:
- ✅ Navigate the UserSync codebase
- ✅ Understand the execution flow
- ✅ Know where multi-source logic lives
- ✅ Modify sync behavior
- ✅ Add new features
- ✅ Debug issues
- ✅ Write tests

**Welcome to the Apache Ranger UserSync development team!** 🚀

---

## Quick Command Reference

```bash
# Build
mvn clean install

# Run tests
mvn test

# Run specific test
mvn test -Dtest=TestCompositeUserGroupSource

# Run with debug
mvn test -X -Dtest=TestCompositeUserGroupSource

# Skip tests
mvn clean install -DskipTests

# Run UserSync locally
java -cp "target/classes:lib/*:conf" \
     org.apache.ranger.usergroupsync.UserGroupSync
```

---

**Happy Coding!** 🎊


