# Multi-Source LDAP Testing with ApacheDS

## Overview

This guide explains the new test classes created for testing multi-source UserSync with embedded LDAP servers using ApacheDS.

---

## Test Classes

### 1. TestMultiSourceLdap.java

**Purpose**: Tests multi-source functionality with a single ApacheDS instance  
**Location**: `ugsync/src/test/java/org/apache/ranger/usergroupsync/TestMultiSourceLdap.java`  
**Framework**: ApacheDS with @CreateDS annotations  

#### Test Cases (10 tests)

| Test Method | Purpose | Modes Tested |
|-------------|---------|--------------|
| `testMultiSourceSingleLdap` | Baseline test with one LDAP source | Sequential |
| `testMultiSourceSequentialUnixAndLdap` | Unix + LDAP sequential | Sequential |
| `testMultiSourceParallelUnixAndLdap` | Unix + LDAP parallel | Parallel |
| `testMultiSourceWithLdapFilters` | Per-source LDAP filters | Sequential |
| `testMultiSourceWithGroupSearch` | Group synchronization | Sequential |
| `testMultiSourceWithMultipleOUs` | Multiple organizational units | Sequential |
| `testMultiSourceWithPagedResults` | Paged LDAP queries | Sequential |
| `testMultiSourceWithCaseConversion` | Username/groupname case conversion | Sequential |
| `testMultiSourceWithFailingLdapSource` | Error handling with unavailable source | Sequential |
| `testMultiSourcePerSourceIntervals` | Per-source sync intervals | Parallel |

#### Key Features Tested

✅ Sequential multi-source execution  
✅ Parallel multi-source execution  
✅ Unix + LDAP combination  
✅ LDAP user filters  
✅ LDAP group search  
✅ Multiple OUs  
✅ Paged results  
✅ Case conversion  
✅ Error handling  
✅ Per-source intervals  

---

### 2. TestDualLdapServers.java

**Purpose**: Tests multiple LDAP sources with TWO separate ApacheDS instances  
**Location**: `ugsync/src/test/java/org/apache/ranger/usergroupsync/TestDualLdapServers.java`  
**Framework**: Programmatically created ApacheDS instances  

#### Test Cases (6 tests)

| Test Method | Purpose | LDAP Servers | Users/Groups |
|-------------|---------|--------------|--------------|
| `testSequentialSyncFromTwoLdapServers` | Sequential sync from 2 servers | 2 | 6 users |
| `testParallelSyncFromTwoLdapServers` | Parallel sync from 2 servers | 2 | 6 users |
| `testSyncGroupsFromTwoLdapServers` | Group sync from 2 servers | 2 | 6 users, 4 groups |
| `testSyncFromTwoLdapServersWithDifferentFilters` | Per-server filters | 2 | 3 users (filtered) |
| `testDuplicateUsersAcrossLdapServers` | Duplicate user handling | 2 | 7 unique users |

#### LDAP Server Configuration

**Server 1**:
- Port: 11389
- Base DN: DC=company1,DC=com
- Users: user1, user2, user3
- Groups: Group1, Group2

**Server 2**:
- Port: 12389
- Base DN: DC=company2,DC=com
- Users: user4, user5, user6
- Groups: Group3, Group4

#### Key Features Tested

✅ True multi-LDAP scenario (2 independent servers)  
✅ Sequential aggregation from multiple LDAPs  
✅ Parallel aggregation from multiple LDAPs  
✅ Group synchronization from multiple LDAPs  
✅ Per-server filtering  
✅ Duplicate user handling across servers  
✅ Different base DNs per server  
✅ Independent server configurations  

---

## Test Data

### ADSchema.ldif
**Location**: `ugsync/src/test/resources/ADSchema.ldif`  
**Purpose**: Defines Active Directory schema attributes for ApacheDS  
**Size**: ~2,655 lines  

**Key Attributes Defined**:
- sAMAccountName
- memberOf
- userPrincipalName
- pwdLastSet
- memberuid
- gidNumber
- uidNumber

### Test Data Structure (TestDualLdapServers)

```
LDAP Server 1 (company1.com)
└── DC=company1,DC=com
    ├── cn=users
    │   ├── user1
    │   ├── user2
    │   └── user3
    └── OU=Groups
        ├── Group1
        └── Group2

LDAP Server 2 (company2.com)
└── DC=company2,DC=com
    ├── cn=users
    │   ├── user4
    │   ├── user5
    │   └── user6
    └── OU=Groups
        ├── Group3
        └── Group4
```

---

## Running the Tests

### Run All Multi-Source LDAP Tests
```bash
cd ugsync
mvn test -Dtest=TestMultiSourceLdap,TestDualLdapServers
```

### Run Specific Test Class
```bash
# Test with single LDAP server
mvn test -Dtest=TestMultiSourceLdap

# Test with dual LDAP servers
mvn test -Dtest=TestDualLdapServers
```

### Run Specific Test Method
```bash
# Test sequential sync
mvn test -Dtest=TestDualLdapServers#testSequentialSyncFromTwoLdapServers

# Test parallel sync
mvn test -Dtest=TestDualLdapServers#testParallelSyncFromTwoLdapServers

# Test duplicate handling
mvn test -Dtest=TestDualLdapServers#testDuplicateUsersAcrossLdapServers
```

### Run with Debug Logging
```bash
mvn test -Dtest=TestMultiSourceLdap -X
```

---

## Test Configuration Examples

### Example 1: Sequential Multi-LDAP
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>

<property>
    <name>ranger.usersync.sync.source.parallel.enabled</name>
    <value>false</value>
</property>

<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>

<!-- LDAP 1 Configuration -->
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://127.0.0.1:11389</value>
</property>

<!-- LDAP 2 Configuration -->
<property>
    <name>ranger.usersync.ldap.2.url</name>
    <value>ldap://127.0.0.1:12389</value>
</property>
```

### Example 2: Parallel Multi-LDAP with Intervals
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>

<property>
    <name>ranger.usersync.sync.source.parallel.enabled</name>
    <value>true</value>
</property>

<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>

<!-- Per-source intervals -->
<property>
    <name>ranger.usersync.sync.source.interval.ldap.1</name>
    <value>300000</value> <!-- 5 minutes -->
</property>

<property>
    <name>ranger.usersync.sync.source.interval.ldap.2</name>
    <value>600000</value> <!-- 10 minutes -->
</property>
```

### Example 3: Unix + LDAP
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>

<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,ldap.1</value>
</property>

<!-- Unix configuration -->
<property>
    <name>ranger.usersync.unix.minUserId</name>
    <value>500</value>
</property>

<!-- LDAP configuration -->
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://127.0.0.1:11389</value>
</property>
```

---

## Test Assertions

### User Count Assertions
```java
assertEquals("Should have synced 6 users from both LDAP servers", 
             6, sink.getTotalUsers());
```

### User Presence Assertions
```java
assertTrue("Should contain user1 from server 1", 
           sink.getAllUsers().contains("user1"));
assertTrue("Should contain user4 from server 2", 
           sink.getAllUsers().contains("user4"));
```

### Group Count Assertions
```java
assertEquals("Should have synced 4 groups from both LDAP servers", 
             4, sink.getTotalGroups());
```

### Source Type Assertions
```java
assertTrue("Multi-source should be CompositeUserGroupSource", 
           multiSource instanceof CompositeUserGroupSource);

assertTrue("Multi-source should be ParallelCompositeUserGroupSource", 
           multiSource instanceof ParallelCompositeUserGroupSource);
```

### Duplicate Handling Assertions
```java
assertEquals("Should have 7 unique users (duplicate handled)", 
             7, sink.getTotalUsers());
```

---

## Test Execution Flow

### TestMultiSourceLdap

```
1. @Before setup()
   ├─ Start ApacheDS (single instance)
   ├─ Apply ADSchema.ldif
   └─ Initialize config and sink

2. Test Method
   ├─ Configure multi-source properties
   ├─ Get UserGroupSource (Composite or Parallel)
   ├─ Initialize source
   ├─ Initialize sink
   ├─ Call source.updateSink(sink)
   └─ Assert results

3. @After shutdown()
   ├─ Clear sink
   ├─ Stop LDAP server
   ├─ Shutdown directory service
   └─ Clear configuration
```

### TestDualLdapServers

```
1. @Before setup()
   ├─ Create DirectoryService 1
   │  ├─ Create partition for company1.com
   │  ├─ Add base entry
   │  └─ Populate with users/groups
   ├─ Create LdapServer 1 (port 11389)
   ├─ Create DirectoryService 2
   │  ├─ Create partition for company2.com
   │  ├─ Add base entry
   │  └─ Populate with users/groups
   ├─ Create LdapServer 2 (port 12389)
   └─ Initialize config and sink

2. Test Method
   ├─ Configure ldap.1 and ldap.2 properties
   ├─ Get UserGroupSource (Composite or Parallel)
   ├─ Initialize both sources
   ├─ Initialize sink
   ├─ Call source.updateSink(sink)
   └─ Assert aggregated results

3. @After shutdown()
   ├─ Clear sink
   ├─ Stop both LDAP servers
   ├─ Shutdown both directory services
   └─ Clear configuration
```

---

## Comparison with Existing Tests

| Aspect | Existing Tests | New Tests |
|--------|---------------|-----------|
| **File** | TestLdapUserGroup.java | TestMultiSourceLdap.java, TestDualLdapServers.java |
| **LDAP Servers** | 1 | 1 or 2 |
| **Sources** | Single | Multiple (Unix + LDAP, LDAP.1 + LDAP.2) |
| **Modes** | Single source only | Sequential, Parallel |
| **Framework** | @CreateDS annotations | @CreateDS + programmatic |
| **Test Count** | 18 tests | 16 tests |
| **Focus** | LDAP features | Multi-source aggregation |
| **Scenarios** | Filters, OUs, groups | Multi-server, duplicates, parallel |

---

## Benefits of These Tests

### 1. True Multi-LDAP Validation
- Tests with two actual LDAP servers running
- Verifies data aggregation from multiple sources
- Validates independent server configurations

### 2. Comprehensive Coverage
- Sequential and parallel modes
- Unix + LDAP combinations
- Error handling and fallback
- Duplicate user handling

### 3. Real-World Scenarios
- Enterprise with multiple AD servers
- Hybrid Unix + LDAP environments
- Different base DNs per server
- Per-server filtering and configuration

### 4. Framework Validation
- Tests CompositeUserGroupSource
- Tests ParallelCompositeUserGroupSource
- Tests IndexedLdapUserGroupBuilder
- Tests SourceSyncTask

---

## Common Test Patterns

### Pattern 1: Sequential Multi-Source
```java
config.setProperty("ranger.usersync.sync.source.multi.enabled", "true");
config.setProperty("ranger.usersync.sync.source.parallel.enabled", "false");
config.setProperty("ranger.usersync.sync.source.multi.list", "ldap.1,ldap.2");
// Configure ldap.1 and ldap.2
UserGroupSource source = config.getUserGroupSource();
assertTrue(source instanceof CompositeUserGroupSource);
```

### Pattern 2: Parallel Multi-Source
```java
config.setProperty("ranger.usersync.sync.source.multi.enabled", "true");
config.setProperty("ranger.usersync.sync.source.parallel.enabled", "true");
config.setProperty("ranger.usersync.sync.source.multi.list", "ldap.1,ldap.2");
config.setProperty("ranger.usersync.sync.source.interval.ldap.1", "300000");
config.setProperty("ranger.usersync.sync.source.interval.ldap.2", "600000");
UserGroupSource source = config.getUserGroupSource();
assertTrue(source instanceof ParallelCompositeUserGroupSource);
```

### Pattern 3: Verify Aggregation
```java
multiSource.init();
sink.init();
multiSource.updateSink(sink);

assertEquals(expectedTotalUsers, sink.getTotalUsers());
assertEquals(expectedTotalGroups, sink.getTotalGroups());

assertTrue(sink.getAllUsers().contains("user1"));
assertTrue(sink.getAllUsers().contains("user4"));
```

---

## Troubleshooting Tests

### Issue: Port Already in Use
```
Error: Address already in use: bind
```
**Solution**: Change LDAP_PORT_1 and LDAP_PORT_2 to unused ports

### Issue: LDIF Not Found
```
Error: ADSchema.ldif not found
```
**Solution**: Ensure `src/test/resources/ADSchema.ldif` exists

### Issue: Timeout
```
Error: Test timed out after 60000 milliseconds
```
**Solution**: Increase timeout or check for deadlocks

### Issue: Directory Service Won't Start
```
Error: Failed to start directory service
```
**Solution**: Clean up temp directories, check permissions

---

## Future Enhancements

### Potential Additional Tests

1. **Performance Tests**
   - Measure sequential vs parallel execution time
   - Stress test with large user/group counts
   - Memory usage profiling

2. **Security Tests**
   - SSL/TLS connections
   - Different authentication mechanisms
   - Bind DN authentication

3. **Delta Sync Tests**
   - Incremental updates
   - User/group modifications
   - Deletion handling

4. **Advanced Filtering**
   - Complex LDAP filters
   - Nested group membership
   - Custom attribute mapping

5. **Error Recovery**
   - Network failures
   - Timeout handling
   - Retry logic

---

## Summary

### Test Coverage

| Feature | TestMultiSourceLdap | TestDualLdapServers | Total |
|---------|---------------------|---------------------|-------|
| Sequential mode | ✅ 5 tests | ✅ 3 tests | 8 |
| Parallel mode | ✅ 2 tests | ✅ 1 test | 3 |
| Unix + LDAP | ✅ 2 tests | - | 2 |
| Multi-LDAP | ✅ 1 test | ✅ 5 tests | 6 |
| Error handling | ✅ 1 test | - | 1 |
| **Total Tests** | **10** | **6** | **16** |

### Quick Commands

```bash
# Run all multi-source LDAP tests
mvn test -Dtest=TestMultiSourceLdap,TestDualLdapServers

# Run only sequential tests
mvn test -Dtest=TestDualLdapServers#testSequentialSyncFromTwoLdapServers

# Run only parallel tests
mvn test -Dtest=TestDualLdapServers#testParallelSyncFromTwoLdapServers

# Run with full output
mvn test -Dtest=TestMultiSourceLdap -X
```

---

**These tests provide comprehensive validation of multi-source LDAP synchronization with embedded ApacheDS servers!** 🎉


