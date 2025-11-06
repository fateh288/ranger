# Quick Start Guide: Multiple Sync Sources

## Overview
This guide will help you quickly set up Apache Ranger UserSync with multiple sync sources.

## Prerequisites
- Apache Ranger installed and configured
- Access to Ranger UserSync configuration files
- At least one sync source already working (Unix or LDAP)

## Step 1: Stop UserSync Service
```bash
sudo service ranger-usersync stop
```

## Step 2: Backup Configuration
```bash
cd $RANGER_HOME/usersync/conf
cp ranger-ugsync-site.xml ranger-ugsync-site.xml.backup
```

## Step 3: Edit Configuration

Edit `ranger-ugsync-site.xml` and add these properties:

### Enable Multiple Sync Sources
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
    <description>Enable multiple sync sources</description>
</property>

<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,ldap</value>
    <description>Comma-separated list of sync sources (unix, ldap, or custom class names)</description>
</property>
```

### Configure Unix Source (if using Unix)
```xml
<property>
    <name>ranger.usersync.unix.minUserId</name>
    <value>500</value>
</property>

<property>
    <name>ranger.usersync.unix.minGroupId</name>
    <value>500</value>
</property>
```

### Configure LDAP Source (if using LDAP)
```xml
<property>
    <name>ranger.usersync.ldap.url</name>
    <value>ldap://your-ldap-server:389</value>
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

<property>
    <name>ranger.usersync.group.searchbase</name>
    <value>ou=groups,dc=example,dc=com</value>
</property>
```

## Step 4: Start UserSync Service
```bash
sudo service ranger-usersync start
```

## Step 5: Verify

### Check Logs
```bash
tail -f $RANGER_HOME/usersync/logs/usersync.log
```

Look for these log messages:
```
INFO: Configuring multi-sync source with: [unix, ldap]
INFO: Adding source: unix (org.apache.ranger.unixusersync.process.UnixUserGroupBuilder)
INFO: Adding source: ldap (org.apache.ranger.ldapusersync.process.LdapUserGroupBuilder)
INFO: Initializing 2 sync sources
INFO: Successfully initialized source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
INFO: Successfully initialized source: org.apache.ranger.ldapusersync.process.LdapUserGroupBuilder
INFO: Starting sync from 2 sources
INFO: Sync completed. Success: 2, Failures: 0
```

### Check Ranger Admin UI
1. Log in to Ranger Admin UI (http://your-ranger-host:6080)
2. Go to Settings → Users/Groups/Roles
3. Verify that users and groups from both sources are present

## Common Configurations

### Configuration 1: Unix Only
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>false</value>
</property>
<property>
    <name>ranger.usersync.sync.source</name>
    <value>unix</value>
</property>
```

### Configuration 2: LDAP Only
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>false</value>
</property>
<property>
    <name>ranger.usersync.sync.source</name>
    <value>ldap</value>
</property>
```

### Configuration 3: Unix + LDAP (Multiple Sources)
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,ldap</value>
</property>
```

### Configuration 4: Multiple LDAP Sources
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>

<!-- LDAP Source 1 -->
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://primary-ldap:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.1.binddn</name>
    <value>cn=admin,dc=primary,dc=com</value>
</property>
<!-- ... other ldap.1 properties ... -->

<!-- LDAP Source 2 -->
<property>
    <name>ranger.usersync.ldap.2.url</name>
    <value>ldap://secondary-ldap:389</value>
</property>
<property>
    <name>ranger.usersync.ldap.2.binddn</name>
    <value>cn=admin,dc=secondary,dc=com</value>
</property>
<!-- ... other ldap.2 properties ... -->
```

### Configuration 5: Unix + Multiple LDAP
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,ldap.1,ldap.2</value>
</property>
```

### Configuration 6: Custom Source Classes
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,com.example.CustomUserGroupBuilder</value>
</property>
```

## Troubleshooting

### Issue: UserSync fails to start
**Check:**
- Configuration syntax is correct (valid XML)
- All required properties for each source are configured
- LDAP connectivity (if using LDAP)
- File permissions (if using Unix)

**Solution:**
```bash
# Check configuration
cat $RANGER_HOME/usersync/conf/ranger-ugsync-site.xml | grep -A2 "sync.source"

# Check logs
tail -100 $RANGER_HOME/usersync/logs/usersync.log
```

### Issue: One source is not syncing
**Check:**
- Source-specific configuration is complete
- Source-specific connectivity (LDAP URL, etc.)
- Logs for source-specific errors

**Solution:**
Check logs for error messages specific to the failing source:
```bash
grep -i "error" $RANGER_HOME/usersync/logs/usersync.log | grep -i "ldap"
```

### Issue: Duplicate users/groups
**This is expected behavior.** If a user exists in both sources:
- The last source's data will be used
- Users are merged based on username
- Consider using filters to avoid duplicates

**Solution:**
Use search filters to exclude specific users/groups from one source:
```xml
<!-- For LDAP: Exclude users that exist in Unix -->
<property>
    <name>ranger.usersync.ldap.user.searchfilter</name>
    <value>(&amp;(objectClass=person)(!(uid=root)))</value>
</property>
```

### Issue: Performance is slow
**Reason:** Sources are synced sequentially, not in parallel.

**Solution:**
- Adjust sync interval to run less frequently
- Use filters to reduce the number of users/groups synced
- Consider syncing from fewer sources

## Performance Tuning

### Adjust Sync Interval
```xml
<property>
    <name>ranger.usersync.sleeptimeinmillisbetweensynccycle</name>
    <value>300000</value>
    <description>5 minutes (300,000 ms)</description>
</property>
```

### Use Filters
```xml
<!-- LDAP: Only sync users from specific OU -->
<property>
    <name>ranger.usersync.ldap.user.searchbase</name>
    <value>ou=rangers,dc=example,dc=com</value>
</property>

<!-- Unix: Only sync users with UID >= 1000 -->
<property>
    <name>ranger.usersync.unix.minUserId</name>
    <value>1000</value>
</property>
```

## Monitoring

### Key Log Messages

**Successful sync:**
```
INFO: Sync completed. Success: 2, Failures: 0
```

**Partial failure (one source failed):**
```
ERROR: Failed to sync from source: org.apache.ranger.ldapusersync.process.LdapUserGroupBuilder
INFO: Sync completed. Success: 1, Failures: 1
```

**Complete failure:**
```
ERROR: All sync sources failed
```

### Metrics to Monitor

1. **Sync Success Rate**: Should be close to 100%
2. **Sync Duration**: Should be consistent
3. **User/Group Count**: Should match source systems
4. **Error Rate**: Should be zero or very low

## Reverting to Single Source

If you need to revert to single source mode:

1. Stop UserSync:
```bash
sudo service ranger-usersync stop
```

2. Edit configuration:
```xml
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>false</value>
</property>

<property>
    <name>ranger.usersync.sync.source</name>
    <value>ldap</value>  <!-- or unix -->
</property>
```

3. Start UserSync:
```bash
sudo service ranger-usersync start
```

## Additional Resources

- **Detailed Documentation**: See `MULTI_SYNC_SOURCE_README.md`
- **Multiple LDAP Sources**: See `MULTIPLE_LDAP_SOURCES.md` for syncing from multiple LDAP/AD servers
- **Example Configuration**: See `conf-examples/ranger-ugsync-multi-source-example.xml`
- **Multiple LDAP Example**: See `conf-examples/ranger-ugsync-multi-ldap-example.xml`
- **Implementation Details**: See `IMPLEMENTATION_SUMMARY.md` in the project root

## Support

For issues or questions:
1. Check the logs: `$RANGER_HOME/usersync/logs/usersync.log`
2. Review the detailed documentation in `MULTI_SYNC_SOURCE_README.md`
3. Post to Apache Ranger mailing list or JIRA

## Summary

You've successfully configured Apache Ranger UserSync with multiple sync sources! The system will now sync users and groups from all configured sources automatically.

**Key Points:**
- ✅ Multiple sources configured and enabled
- ✅ All source-specific configurations in place
- ✅ UserSync service running
- ✅ Sync logs show successful operations
- ✅ Users and groups visible in Ranger Admin UI

**Next Steps:**
- Monitor logs for a few sync cycles
- Verify user/group counts match expectations
- Set up monitoring/alerting for sync failures
- Consider performance tuning if needed

