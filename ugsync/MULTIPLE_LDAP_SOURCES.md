# Multiple LDAP Sources Support in Apache Ranger UserSync

## Overview

Apache Ranger UserSync now supports syncing users and groups from **multiple LDAP servers simultaneously**. This is useful when you have:
- Multiple Active Directory domains
- Primary and secondary LDAP servers
- Different organizational LDAP directories
- A combination of LDAP and other sources (Unix, File, etc.)

## Key Features

✅ **Multiple LDAP Servers** - Sync from 2+ LDAP/AD servers simultaneously  
✅ **Independent Configuration** - Each LDAP source has its own URL, credentials, search bases  
✅ **Mix with Other Sources** - Combine LDAP sources with Unix, File sources, etc.  
✅ **Simple Configuration** - Use indexed properties (ldap.1, ldap.2, etc.)  
✅ **Backward Compatible** - Existing single LDAP configurations continue to work  

## Quick Start

### Example: Two LDAP Servers

```xml
<configuration>
    <!-- Enable multiple sync sources -->
    <property>
        <name>ranger.usersync.sync.source.multi.enabled</name>
        <value>true</value>
    </property>
    
    <!-- Specify two LDAP sources -->
    <property>
        <name>ranger.usersync.sync.source.multi.list</name>
        <value>ldap.1,ldap.2</value>
    </property>
    
    <!-- LDAP Source 1 Configuration -->
    <property>
        <name>ranger.usersync.ldap.1.url</name>
        <value>ldap://primary-dc.company.com:389</value>
    </property>
    <property>
        <name>ranger.usersync.ldap.1.binddn</name>
        <value>cn=admin,dc=company,dc=com</value>
    </property>
    <property>
        <name>ranger.usersync.ldap.1.ldapbindpassword</name>
        <value>primary-password</value>
    </property>
    <property>
        <name>ranger.usersync.ldap.1.user.searchbase</name>
        <value>ou=users,dc=company,dc=com</value>
    </property>
    
    <!-- LDAP Source 2 Configuration -->
    <property>
        <name>ranger.usersync.ldap.2.url</name>
        <value>ldap://secondary-dc.company.com:389</value>
    </property>
    <property>
        <name>ranger.usersync.ldap.2.binddn</name>
        <value>cn=admin,dc=company,dc=com</value>
    </property>
    <property>
        <name>ranger.usersync.ldap.2.ldapbindpassword</name>
        <value>secondary-password</value>
    </property>
    <property>
        <name>ranger.usersync.ldap.2.user.searchbase</name>
        <value>ou=users,dc=company,dc=com</value>
    </property>
</configuration>
```

## Configuration Format

### Indexed LDAP Sources

Use **ldap.N** format where N is a number starting from 1:

```
ldap.1, ldap.2, ldap.3, ...
```

### Property Naming Convention

For each indexed LDAP source, replace `ranger.usersync.ldap.` with `ranger.usersync.ldap.N.`:

| Standard Property | Indexed Property for Source 1 | Indexed Property for Source 2 |
|-------------------|-------------------------------|-------------------------------|
| `ranger.usersync.ldap.url` | `ranger.usersync.ldap.1.url` | `ranger.usersync.ldap.2.url` |
| `ranger.usersync.ldap.binddn` | `ranger.usersync.ldap.1.binddn` | `ranger.usersync.ldap.2.binddn` |
| `ranger.usersync.ldap.ldapbindpassword` | `ranger.usersync.ldap.1.ldapbindpassword` | `ranger.usersync.ldap.2.ldapbindpassword` |
| `ranger.usersync.ldap.searchBase` | `ranger.usersync.ldap.1.searchBase` | `ranger.usersync.ldap.2.searchBase` |
| `ranger.usersync.ldap.user.searchbase` | `ranger.usersync.ldap.1.user.searchbase` | `ranger.usersync.ldap.2.user.searchbase` |

## All Supported LDAP Properties

Each LDAP source can have its own values for these properties:

### Connection Properties
- `ranger.usersync.ldap.N.url` - LDAP server URL
- `ranger.usersync.ldap.N.binddn` - Bind DN for authentication
- `ranger.usersync.ldap.N.ldapbindpassword` - Bind password
- `ranger.usersync.ldap.N.authentication.mechanism` - Authentication mechanism (simple, GSSAPI, etc.)
- `ranger.usersync.ldap.N.referral` - Referral handling (ignore, follow, throw)
- `ranger.usersync.ldap.N.starttls` - Enable STARTTLS

### User Search Properties
- `ranger.usersync.ldap.N.searchBase` - Base search DN
- `ranger.usersync.ldap.N.user.searchbase` - User search base DN
- `ranger.usersync.ldap.N.user.searchscope` - Search scope (base, one, sub)
- `ranger.usersync.ldap.N.user.objectclass` - User object class
- `ranger.usersync.ldap.N.user.searchfilter` - Additional user search filter
- `ranger.usersync.ldap.N.user.nameattribute` - Username attribute (cn, uid, sAMAccountName, etc.)
- `ranger.usersync.ldap.N.user.groupnameattribute` - Group membership attributes (memberOf, etc.)

### Group Search Properties
- `ranger.usersync.ldap.N.group.searchbase` - Group search base DN
- `ranger.usersync.ldap.N.group.searchscope` - Group search scope
- `ranger.usersync.ldap.N.group.objectclass` - Group object class
- `ranger.usersync.ldap.N.group.searchfilter` - Additional group search filter
- `ranger.usersync.ldap.N.group.nameattribute` - Group name attribute
- `ranger.usersync.ldap.N.group.memberattributename` - Member attribute name

### Delta Sync Properties
- `ranger.usersync.ldap.N.deltasync` - Enable delta/incremental sync

## Use Cases

### Use Case 1: Primary and Secondary AD Domains

**Scenario:** Your organization has two Active Directory domains that need to be synced.

```xml
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>

<!-- Primary AD -->
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://primary-ad.company.com:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.1.user.searchbase</name>
    <value>dc=primary,dc=company,dc=com</value>
</property>

<!-- Secondary AD -->
<property>
    <name>ranger.usersync.ldap.2.url</name>
    <value>ldap://secondary-ad.company.com:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.2.user.searchbase</name>
    <value>dc=secondary,dc=company,dc=com</value>
</property>
```

### Use Case 2: Different Organizational Units

**Scenario:** Sync from different OUs within the same LDAP server (though single LDAP with proper filters might be simpler).

```xml
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>

<!-- Engineering OU -->
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://ldap.company.com:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.1.user.searchbase</name>
    <value>ou=engineering,dc=company,dc=com</value>
</property>

<!-- Operations OU -->
<property>
    <name>ranger.usersync.ldap.2.url</name>
    <value>ldap://ldap.company.com:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.2.user.searchbase</name>
    <value>ou=operations,dc=company,dc=com</value>
</property>
```

### Use Case 3: LDAP + Unix + Additional LDAP

**Scenario:** Sync from Unix, primary LDAP, and an additional LDAP for contractors.

```xml
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,ldap.1,ldap.2</value>
</property>

<!-- Unix configuration -->
<property>
    <name>ranger.usersync.unix.minUserId</name>
    <value>1000</value>
</property>

<!-- Employee LDAP -->
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://employee-ldap.company.com:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.1.user.searchbase</name>
    <value>ou=employees,dc=company,dc=com</value>
</property>

<!-- Contractor LDAP -->
<property>
    <name>ranger.usersync.ldap.2.url</name>
    <value>ldap://contractor-ldap.vendor.com:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.2.user.searchbase</name>
    <value>ou=contractors,dc=vendor,dc=com</value>
</property>
```

### Use Case 4: Three or More LDAP Sources

```xml
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2,ldap.3,ldap.4</value>
</property>

<!-- Configure each ldap.1, ldap.2, ldap.3, ldap.4 with their own properties -->
```

## How It Works

### Architecture

```
UserGroupSync
    ↓
CompositeUserGroupSource
    ↓
    ├── IndexedLdapUserGroupBuilder (index=1)
    │   └── LdapUserGroupBuilder (with ldap.1.* properties)
    │
    ├── IndexedLdapUserGroupBuilder (index=2)
    │   └── LdapUserGroupBuilder (with ldap.2.* properties)
    │
    └── IndexedLdapUserGroupBuilder (index=3)
        └── LdapUserGroupBuilder (with ldap.3.* properties)
```

### Property Mapping

When `ldap.1` is used:
1. `IndexedLdapUserGroupBuilder` is created with index=1
2. During initialization, it reads properties like `ranger.usersync.ldap.1.url`
3. These are mapped to `ranger.usersync.ldap.url` for the underlying `LdapUserGroupBuilder`
4. The standard `LdapUserGroupBuilder` reads the mapped properties
5. Similar process happens for `ldap.2`, `ldap.3`, etc.

### Sync Process

1. UserSync starts and loads configuration
2. Creates `CompositeUserGroupSource` with multiple `IndexedLdapUserGroupBuilder` instances
3. Each indexed source initializes with its own configuration
4. During sync cycle:
   - Source 1 syncs from its LDAP server
   - Source 2 syncs from its LDAP server
   - Source N syncs from its LDAP server
5. All users/groups are merged in the sink (PolicyMgrUserGroupBuilder)

## Troubleshooting

### Issue: "Invalid indexed LDAP source format"

**Cause:** Incorrect source specification format

**Solution:** Use `ldap.1`, `ldap.2`, etc. (not `ldap1`, `ldap_1`, or `ldap-1`)

```xml
<!-- CORRECT -->
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>

<!-- INCORRECT -->
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap1,ldap2</value>  <!-- Missing dot notation -->
</property>
```

### Issue: One LDAP source fails to sync

**Check:**
1. Source-specific properties are configured correctly
2. LDAP server is reachable
3. Credentials are valid
4. Search bases exist

**Solution:**
```bash
# Check logs for specific source
tail -f $RANGER_HOME/usersync/logs/usersync.log | grep "ldap.1"

# Test LDAP connectivity
ldapsearch -x -H ldap://your-server:389 -D "cn=admin,dc=example,dc=com" -W -b "dc=example,dc=com"
```

### Issue: Duplicate users from multiple sources

**This is expected behavior** when the same user exists in multiple LDAP sources.

**Solutions:**
1. **Use filters** to exclude duplicates from one source:
```xml
<property>
    <name>ranger.usersync.ldap.2.user.searchfilter</name>
    <value>(&amp;(objectClass=person)(!(sAMAccountName=duplicate-user)))</value>
</property>
```

2. **Use different search bases** to avoid overlap:
```xml
<!-- Source 1: Only engineering -->
<property>
    <name>ranger.usersync.ldap.1.user.searchbase</name>
    <value>ou=engineering,dc=company,dc=com</value>
</property>

<!-- Source 2: Only operations -->
<property>
    <name>ranger.usersync.ldap.2.user.searchbase</name>
    <value>ou=operations,dc=company,dc=com</value>
</property>
```

3. **Accept the behavior** - The last source's data will be used for the user

### Issue: Performance degradation

**Cause:** Multiple LDAP sources are synced sequentially

**Solutions:**
1. **Increase sync interval:**
```xml
<property>
    <name>ranger.usersync.sleeptimeinmillisbetweensynccycle</name>
    <value>600000</value>  <!-- 10 minutes -->
</property>
```

2. **Use filters to reduce user/group counts:**
```xml
<property>
    <name>ranger.usersync.ldap.1.user.searchfilter</name>
    <value>(&amp;(objectClass=person)(memberOf=cn=hadoop-users,ou=groups,dc=example,dc=com))</value>
</property>
```

3. **Enable delta sync:**
```xml
<property>
    <name>ranger.usersync.ldap.1.deltasync</name>
    <value>true</value>
</property>
<property>
    <name>ranger.usersync.ldap.2.deltasync</name>
    <value>true</value>
</property>
```

## Best Practices

### 1. Use Descriptive Comments
```xml
<!-- Primary AD Domain - Corporate Users -->
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://corp-ad.company.com:389</value>
</property>

<!-- Secondary AD Domain - Regional Office -->
<property>
    <name>ranger.usersync.ldap.2.url</name>
    <value>ldap://regional-ad.company.com:389</value>
</property>
```

### 2. Use Credential Store for Passwords
Instead of plain text passwords, use Ranger's credential store:
```bash
# Create credential alias
ranger-usersync-cred.sh create ldap1.bindpassword -value 'actual-password' \
  -provider jceks://file/etc/ranger/usersync/conf/rangerusersync.jceks

# Reference in configuration
<property>
    <name>ranger.usersync.ldap.1.ldapbindpassword</name>
    <value>_</value>
</property>
<property>
    <name>ranger.usersync.ldap.1.bindalias</name>
    <value>ldap1.bindpassword</value>
</property>
```

### 3. Test Each Source Individually First
Before configuring multiple sources, test each one individually:
```xml
<!-- Test ldap.1 first -->
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1</value>
</property>
<!-- ... ldap.1 configuration ... -->

<!-- Once ldap.1 works, add ldap.2 -->
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>
```

### 4. Monitor Sync Duration
Keep an eye on how long syncs take with multiple sources:
```bash
grep "Sync completed" $RANGER_HOME/usersync/logs/usersync.log | tail -20
```

### 5. Use Appropriate Search Scopes
- `base` - Only the base entry
- `one` - One level below base
- `sub` - All levels below base (most common)

```xml
<property>
    <name>ranger.usersync.ldap.1.user.searchscope</name>
    <value>sub</value>  <!-- Search all sub-levels -->
</property>
```

## Limitations

1. **Sequential Sync** - Sources are synced one after another, not in parallel
2. **Shared Common Properties** - Some properties (like paged results settings) are shared across all sources
3. **Same Sink** - All sources sync to the same Ranger Admin instance
4. **No Conflict Resolution** - If duplicate users exist, last source wins

## Migration from Single LDAP

### Before (Single LDAP):
```xml
<property>
    <name>ranger.usersync.sync.source</name>
    <value>ldap</value>
</property>
<property>
    <name>ranger.usersync.ldap.url</name>
    <value>ldap://ldap.company.com:389</value>
</property>
```

### After (Multiple LDAP):
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://ldap1.company.com:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.2.url</name>
    <value>ldap://ldap2.company.com:389</value>
</property>
```

## Examples

See the complete example configuration:
- `conf-examples/ranger-ugsync-multi-ldap-example.xml`

## Additional Resources

- **General Multi-Source Documentation**: `MULTI_SYNC_SOURCE_README.md`
- **Quick Start Guide**: `QUICK_START_MULTI_SYNC.md`
- **Implementation Details**: `../IMPLEMENTATION_SUMMARY.md`

## Summary

Multiple LDAP source support enables you to:
- ✅ Sync from multiple AD/LDAP servers simultaneously
- ✅ Configure each source independently
- ✅ Mix LDAP sources with other sources (Unix, File)
- ✅ Maintain backward compatibility with existing configurations

The implementation uses indexed properties (`ldap.1.*`, `ldap.2.*`, etc.) to provide clean, manageable configuration for multiple LDAP sources.


