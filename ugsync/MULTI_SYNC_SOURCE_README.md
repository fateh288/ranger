# Multiple Sync Sources Support in Apache Ranger UserSync

## Overview

Apache Ranger UserSync now supports syncing users and groups from multiple sources simultaneously. This enables scenarios where users and groups need to be synced from both Unix and LDAP sources, or any combination of supported sync sources.

## Configuration

To enable multiple sync sources, you need to configure the following properties in your `ranger-ugsync-site.xml` file:

### Required Properties

1. **ranger.usersync.sync.source.multi.enabled**
   - Description: Enables multiple sync source support
   - Values: `true` or `false`
   - Default: `false`
   - Example: `<value>true</value>`

2. **ranger.usersync.sync.source.multi.list**
   - Description: Comma-separated list of sync sources to use
   - Values: `unix`, `ldap`, or fully qualified class names
   - Example: `<value>unix,ldap</value>`

### Important Notes

- When multi-sync source is enabled, the `ranger.usersync.sync.source` property is ignored
- All source-specific configurations (LDAP URL, Unix password file, etc.) must still be properly configured
- Each sync source will be initialized and executed in the order specified in the list
- If one source fails, the sync will continue with the remaining sources

## Example Configuration

### Example 1: Unix and LDAP

```xml
<configuration>
    <!-- Enable multiple sync sources -->
    <property>
        <name>ranger.usersync.sync.source.multi.enabled</name>
        <value>true</value>
    </property>
    
    <!-- Specify sources: unix and ldap -->
    <property>
        <name>ranger.usersync.sync.source.multi.list</name>
        <value>unix,ldap</value>
    </property>
    
    <!-- Unix configuration -->
    <property>
        <name>ranger.usersync.unix.minUserId</name>
        <value>500</value>
    </property>
    
    <!-- LDAP configuration -->
    <property>
        <name>ranger.usersync.ldap.url</name>
        <value>ldap://localhost:389</value>
    </property>
    
    <property>
        <name>ranger.usersync.ldap.binddn</name>
        <value>cn=admin,dc=example,dc=com</value>
    </property>
    
    <property>
        <name>ranger.usersync.ldap.ldapbindpassword</name>
        <value>your-password</value>
    </property>
    
    <property>
        <name>ranger.usersync.ldap.user.searchbase</name>
        <value>ou=users,dc=example,dc=com</value>
    </property>
    
    <!-- Other required properties... -->
</configuration>
```

### Example 2: LDAP Only (Single Source - Compatible with Old Configuration)

```xml
<configuration>
    <!-- Disable multiple sync sources -->
    <property>
        <name>ranger.usersync.sync.source.multi.enabled</name>
        <value>false</value>
    </property>
    
    <!-- Use traditional single source configuration -->
    <property>
        <name>ranger.usersync.sync.source</name>
        <value>ldap</value>
    </property>
    
    <!-- LDAP configuration... -->
</configuration>
```

### Example 3: Custom Source Classes

```xml
<configuration>
    <!-- Enable multiple sync sources -->
    <property>
        <name>ranger.usersync.sync.source.multi.enabled</name>
        <value>true</value>
    </property>
    
    <!-- Use custom source classes -->
    <property>
        <name>ranger.usersync.sync.source.multi.list</name>
        <value>unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</value>
    </property>
    
    <!-- Configuration for each source... -->
</configuration>
```

## Behavior

### Initialization

When UserSync starts with multiple sources enabled:
1. Each source is instantiated in the order specified
2. Each source's `init()` method is called
3. If any source fails to initialize, the entire initialization fails

### Sync Cycle

During each sync cycle:
1. Each source's `updateSink()` method is called in order
2. Users and groups from all sources are merged in the sink (PolicyMgrUserGroupBuilder)
3. If one source fails, the sync continues with remaining sources
4. The sync is considered successful if at least one source succeeds

### Logging

The implementation provides detailed logging:
- Source initialization: `INFO` level
- Sync progress: `INFO` level
- Errors: `ERROR` level
- Changes detection: `DEBUG` level

Example log output:
```
INFO: Configuring multi-sync source with: [unix, ldap]
INFO: Adding source: unix (org.apache.ranger.unixusersync.process.UnixUserGroupBuilder)
INFO: Adding source: ldap (org.apache.ranger.ldapusersync.process.LdapUserGroupBuilder)
INFO: Initializing 2 sync sources
INFO: Successfully initialized source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
INFO: Successfully initialized source: org.apache.ranger.ldapusersync.process.LdapUserGroupBuilder
INFO: Starting sync from 2 sources
INFO: Successfully synced from source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
INFO: Successfully synced from source: org.apache.ranger.ldapusersync.process.LdapUserGroupBuilder
INFO: Sync completed. Success: 2, Failures: 0
```

## Backward Compatibility

This implementation is fully backward compatible:
- Existing single-source configurations continue to work without changes
- The `ranger.usersync.sync.source` property is still supported
- Multi-source is opt-in via the `ranger.usersync.sync.source.multi.enabled` property

## Limitations

1. All sources must be compatible with the same sink implementation
2. Sources are executed sequentially, not in parallel
3. There is no built-in conflict resolution for duplicate users/groups (handled by the sink)
4. The `isChanged()` method returns `true` if any source has changes

## Architecture

The implementation uses a composite pattern:

```
UserGroupSync
    ↓
UserGroupSyncConfig.getUserGroupSource()
    ↓
CompositeUserGroupSource (if multi-source enabled)
    ↓
    ├── UnixUserGroupBuilder
    ├── LdapUserGroupBuilder
    └── ... (additional sources)
```

The `CompositeUserGroupSource` class:
- Implements the `UserGroupSource` interface
- Manages a list of source implementations
- Delegates operations to each source
- Handles errors gracefully

## Testing

To test the implementation:

1. Create a test configuration with multiple sources enabled
2. Start UserSync
3. Verify that users and groups from all sources are synced
4. Check logs for successful initialization and sync messages

Example test configuration is provided in the examples above.

## Troubleshooting

### Issue: Sources not being picked up

**Solution:** Check that `ranger.usersync.sync.source.multi.enabled` is set to `true` and `ranger.usersync.sync.source.multi.list` contains valid source identifiers.

### Issue: One source fails initialization

**Solution:** Verify the configuration for the failing source. Check LDAP connectivity for LDAP sources, file permissions for Unix sources, etc.

### Issue: Users from one source overwrite users from another

**Solution:** This is expected behavior. The sink (PolicyMgrUserGroupBuilder) merges users/groups from all sources. If there are conflicts, the last source's data prevails.

## Future Enhancements

Potential improvements for future versions:
1. Parallel source execution
2. Source-specific sync intervals
3. Conflict resolution strategies
4. Per-source error handling policies
5. Dynamic source addition/removal without restart


