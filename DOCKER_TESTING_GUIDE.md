# Testing UserSync Multi-Source Feature in Docker

## Overview

This guide explains how to test the new multi-source UserSync functionality using Docker containers in the Apache Ranger development environment.

---

## Prerequisites

### 1. Docker Setup
- **Docker Engine**: v24.0.5+ 
- **Docker Compose**: v2.20.2+
- **Memory**: Configure Docker with at least 6GB of RAM

### 2. Build Apache Ranger
```bash
cd /Users/fateh.singh/Desktop/Ranger_Apache_Forked/ranger

# Build Ranger
mvn clean package -DskipTests

# Copy artifacts to Docker directory
cp target/ranger-*.tar.gz dev-support/ranger-docker/dist/
cp target/version dev-support/ranger-docker/dist/
```

### 3. Download Dependencies (if testing with Hadoop/Hive/etc)
```bash
cd dev-support/ranger-docker

chmod +x download-archives.sh

# Download only what you need
./download-archives.sh hadoop hive hbase kafka
```

---

## Quick Start: Basic Multi-Source Test

### Step 1: Set Working Directory
```bash
cd dev-support/ranger-docker
```

### Step 2: Set Environment Variables
```bash
# Choose database type (postgres recommended for testing)
export RANGER_DB_TYPE=postgres

# Enable file-based sync source for easy testing
export ENABLE_FILE_SYNC_SOURCE=true
```

### Step 3: Start Ranger Core Services
```bash
# Start Ranger Admin, UserSync, TagSync
docker compose \
    -f docker-compose.ranger.yml \
    -f docker-compose.ranger-usersync.yml \
    up -d
```

### Step 4: Access Ranger Admin
- **URL**: http://localhost:6080
- **Username**: admin
- **Password**: rangerR0cks!

### Step 5: Check UserSync Logs
```bash
# View logs
docker logs -f ranger-usersync

# Or exec into container
docker exec -it ranger-usersync bash
tail -f /var/log/ranger/usersync/usersync.log
```

---

## Testing Scenarios

### Scenario 1: Single Source (Baseline - Unix)

**Configuration**: Default Unix source

**Test**:
```bash
# 1. Start services
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml up -d

# 2. Check logs
docker logs ranger-usersync | grep "initializing source"

# Expected output:
# INFO: initializing source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder

# 3. Verify users in Ranger Admin
# Go to: Settings -> Users/Groups/Roles
# You should see Unix users from the container
```

### Scenario 2: Single File Source

**Setup**:
```bash
# 1. Create custom file source
cat > dev-support/ranger-docker/scripts/my-users.csv << 'EOF'
alice,engineering,developers
bob,engineering,developers,admins
charlie,marketing,analysts
EOF

# 2. Update install properties
docker exec -it ranger-usersync bash

# Inside container:
vi /opt/ranger/usersync/conf/ranger-ugsync-site.xml
```

**Add this configuration**:
```xml
<property>
    <name>ranger.usersync.sync.source</name>
    <value>org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</value>
</property>

<property>
    <name>ranger.usersync.filesource.file</name>
    <value>/home/ranger/scripts/my-users.csv</value>
</property>
```

**Restart and verify**:
```bash
# Restart UserSync
docker restart ranger-usersync

# Check logs
docker logs -f ranger-usersync

# Expected:
# INFO: initializing source: org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder
```

### Scenario 3: Multi-Source Sequential (Unix + File)

**Create configuration file on host**:
```bash
# On host machine
cd dev-support/ranger-docker/scripts

# Create additional file sources
cat > hr-users.csv << 'EOF'
hr_user1,hr,hr_staff
hr_user2,hr,hr_staff
hr_manager,hr,hr_staff,hr_managers
EOF

cat > sales-users.csv << 'EOF'
sales_user1,sales,sales_staff
sales_user2,sales,sales_staff
sales_manager,sales,sales_staff,sales_managers
EOF
```

**Configure multi-source**:
```bash
docker exec -it ranger-usersync bash

# Inside container, edit config:
vi /opt/ranger/usersync/conf/ranger-ugsync-site.xml
```

**Add multi-source configuration**:
```xml
<!-- Enable multi-source -->
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>

<!-- List of sources -->
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</value>
</property>

<!-- File source configuration -->
<property>
    <name>ranger.usersync.filesource.file</name>
    <value>/home/ranger/scripts/ugsync-file-source.csv</value>
</property>
```

**Restart and verify**:
```bash
# Restart
docker restart ranger-usersync

# Check logs
docker logs ranger-usersync | grep -E "multi-sync|Syncing from source"

# Expected output:
# INFO: Configuring multi-sync source with: [unix, org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder] (parallel: false)
# INFO: Starting sync from 2 sources
# INFO: Successfully synced from source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
# INFO: Successfully synced from source: org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder
# INFO: Sync completed. Success: 2, Failures: 0
```

### Scenario 4: Multi-Source Parallel (NEW!)

**Configuration**:
```xml
<!-- Enable multi-source -->
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>

<!-- Enable parallel execution -->
<property>
    <name>ranger.usersync.sync.source.parallel.enabled</name>
    <value>true</value>
</property>

<!-- List of sources -->
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</value>
</property>

<!-- Per-source sync intervals -->
<property>
    <name>ranger.usersync.sync.source.interval.unix</name>
    <value>300000</value> <!-- 5 minutes -->
</property>

<property>
    <name>ranger.usersync.sync.source.interval.org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</name>
    <value>600000</value> <!-- 10 minutes -->
</property>

<!-- File source configuration -->
<property>
    <name>ranger.usersync.filesource.file</name>
    <value>/home/ranger/scripts/ugsync-file-source.csv</value>
</property>
```

**Verify parallel execution**:
```bash
docker logs ranger-usersync | grep -E "parallel|thread|Starting sync task"

# Expected output:
# INFO: Configuring multi-sync source with: [unix, ...] (parallel: true)
# INFO: Starting parallel sync for 2 sources
# INFO: Started sync thread for source: unix (interval: 300000ms)
# INFO: Started sync thread for source: org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder (interval: 600000ms)
# INFO: Starting sync task for source: unix (interval: 300000ms)
# INFO: Successfully synced source: unix (duration: XXXms, total syncs: 1)
```

### Scenario 5: Multiple LDAP Sources (Advanced)

**Prerequisites**: You need access to LDAP servers or use OpenLDAP containers

**Setup OpenLDAP containers** (optional):
```bash
# Add to docker-compose if needed
docker run -d --name ldap1 \
  -p 389:389 \
  -e LDAP_ORGANISATION="Company1" \
  -e LDAP_DOMAIN="company1.com" \
  -e LDAP_ADMIN_PASSWORD="admin" \
  osixia/openldap:1.5.0

docker run -d --name ldap2 \
  -p 1389:389 \
  -e LDAP_ORGANISATION="Company2" \
  -e LDAP_DOMAIN="company2.com" \
  -e LDAP_ADMIN_PASSWORD="admin" \
  osixia/openldap:1.5.0
```

**Configure multiple LDAP sources**:
```xml
<!-- Enable multi-source -->
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>

<!-- Enable parallel -->
<property>
    <name>ranger.usersync.sync.source.parallel.enabled</name>
    <value>true</value>
</property>

<!-- List sources with indexes -->
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>ldap.1,ldap.2</value>
</property>

<!-- LDAP Source 1 Configuration -->
<property>
    <name>ranger.usersync.ldap.1.url</name>
    <value>ldap://ldap1:389</value>
</property>

<property>
    <name>ranger.usersync.ldap.1.binddn</name>
    <value>cn=admin,dc=company1,dc=com</value>
</property>

<property>
    <name>ranger.usersync.ldap.1.ldapbindpassword</name>
    <value>admin</value>
</property>

<property>
    <name>ranger.usersync.ldap.1.user.searchbase</name>
    <value>ou=users,dc=company1,dc=com</value>
</property>

<property>
    <name>ranger.usersync.sync.source.interval.ldap.1</name>
    <value>3600000</value> <!-- 1 hour -->
</property>

<!-- LDAP Source 2 Configuration -->
<property>
    <name>ranger.usersync.ldap.2.url</name>
    <value>ldap://ldap2:389</value>
</property>

<property>
    <name>ranger.usersync.ldap.2.binddn</name>
    <value>cn=admin,dc=company2,dc=com</value>
</property>

<property>
    <name>ranger.usersync.ldap.2.ldapbindpassword</name>
    <value>admin</value>
</property>

<property>
    <name>ranger.usersync.ldap.2.user.searchbase</name>
    <value>ou=users,dc=company2,dc=com</value>
</property>

<property>
    <name>ranger.usersync.sync.source.interval.ldap.2</name>
    <value>7200000</value> <!-- 2 hours -->
</property>
```

---

## Docker Commands Reference

### Container Management

```bash
# Start services
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml up -d

# Stop services
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml down

# Restart UserSync only
docker restart ranger-usersync

# Stop UserSync only
docker stop ranger-usersync

# Remove containers
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml down -v
```

### Logs & Debugging

```bash
# View logs (follow)
docker logs -f ranger-usersync

# View last 100 lines
docker logs --tail 100 ranger-usersync

# View logs with timestamps
docker logs -t ranger-usersync

# Exec into container
docker exec -it ranger-usersync bash

# Inside container - view live logs
tail -f /var/log/ranger/usersync/usersync.log

# Inside container - view with grep
tail -f /var/log/ranger/usersync/usersync.log | grep -E "multi-sync|parallel|thread"

# Inside container - check processes
ps aux | grep ranger
```

### Configuration Management

```bash
# Exec into container
docker exec -it ranger-usersync bash

# Inside container:
# View configuration
cat /opt/ranger/usersync/conf/ranger-ugsync-site.xml

# Edit configuration
vi /opt/ranger/usersync/conf/ranger-ugsync-site.xml

# View install properties
cat /opt/ranger/usersync/install.properties

# Restart after config change
exit
docker restart ranger-usersync
```

### File Management

```bash
# Copy file to container
docker cp my-users.csv ranger-usersync:/home/ranger/scripts/

# Copy file from container
docker cp ranger-usersync:/var/log/ranger/usersync/usersync.log ./usersync.log

# View file in container
docker exec ranger-usersync cat /home/ranger/scripts/ugsync-file-source.csv
```

---

## Creating Custom Docker Configuration

### Option 1: Modify Existing Files

**Edit install properties before building**:
```bash
cd dev-support/ranger-docker/scripts

# Edit ranger-usersync-install.properties
vi ranger-usersync-install.properties
```

Add at the end:
```properties
# Multi-source configuration
ranger.usersync.sync.source.multi.enabled=true
ranger.usersync.sync.source.multi.list=unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder
ranger.usersync.sync.source.parallel.enabled=true
ranger.usersync.sync.source.interval.unix=300000
ranger.usersync.filesource.file=/home/ranger/scripts/ugsync-file-source.csv
```

**Rebuild container**:
```bash
docker compose -f docker-compose.ranger-usersync.yml build --no-cache
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml up -d --force-recreate ranger-usersync
```

### Option 2: Use Custom Docker Compose Override

**Create `docker-compose.override.yml`**:
```yaml
services:
  ranger-usersync:
    environment:
      - MULTI_SYNC_ENABLED=true
      - PARALLEL_SYNC_ENABLED=true
      - SYNC_SOURCES=unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder
    volumes:
      - ./my-custom-config:/opt/ranger/usersync/conf-custom
      - ./my-users.csv:/home/ranger/scripts/my-users.csv
```

**Start with override**:
```bash
docker compose \
    -f docker-compose.ranger.yml \
    -f docker-compose.ranger-usersync.yml \
    -f docker-compose.override.yml \
    up -d
```

### Option 3: Mount Configuration Directory

```bash
# Create local config directory
mkdir -p ./usersync-config

# Create custom ranger-ugsync-site.xml
cat > ./usersync-config/ranger-ugsync-site.xml << 'EOF'
<?xml version="1.0"?>
<?xml-stylesheet type="text/xsl" href="configuration.xsl"?>
<configuration>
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
        <value>unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</value>
    </property>
    
    <property>
        <name>ranger.usersync.sync.source.interval.unix</name>
        <value>300000</value>
    </property>
    
    <property>
        <name>ranger.usersync.filesource.file</name>
        <value>/home/ranger/scripts/ugsync-file-source.csv</value>
    </property>
</configuration>
EOF

# Mount as volume
docker run -d \
    --name ranger-usersync \
    --network rangernw \
    -v $(pwd)/usersync-config:/opt/ranger/usersync/conf \
    ranger-usersync:latest
```

---

## Verification & Monitoring

### Check Sync Status

```bash
# Check if multi-source is enabled
docker exec ranger-usersync grep -A 2 "multi.enabled" /opt/ranger/usersync/conf/ranger-ugsync-site.xml

# Check current sync source
docker logs ranger-usersync | grep "current sync source"

# Expected output for multi-source:
# INFO: current sync source: Multi-Source: [unix, org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder]
```

### Monitor Parallel Execution

```bash
# Watch for thread creation
docker logs ranger-usersync | grep -E "thread|RangerUserSync-"

# Check active threads
docker exec ranger-usersync bash -c "ps aux | grep 'RangerUserSync-'"

# View sync metrics
docker exec ranger-usersync bash -c "tail -f /var/log/ranger/usersync/usersync.log" | grep "Successfully synced source"
```

### Verify Users in Ranger Admin

```bash
# Use Ranger Admin API
curl -u admin:rangerR0cks! \
    http://localhost:6080/service/xusers/users

# Filter for specific users
curl -u admin:rangerR0cks! \
    http://localhost:6080/service/xusers/users | jq '.vXUsers[] | {name: .name, source: .syncSource}'
```

### Check Metrics

```bash
# View metrics file (if enabled)
docker exec ranger-usersync cat /var/log/ranger/usersync/ranger_usersync_metric.json
```

---

## Troubleshooting

### Issue 1: UserSync Container Exits Immediately

**Check logs**:
```bash
docker logs ranger-usersync
```

**Common causes**:
- Ranger Admin not ready
- Database connection failed
- Configuration error

**Solution**:
```bash
# Ensure Ranger Admin is running
docker ps | grep ranger

# Check Ranger Admin logs
docker logs ranger

# Restart UserSync
docker restart ranger-usersync
```

### Issue 2: Configuration Not Taking Effect

**Verify config file**:
```bash
docker exec ranger-usersync cat /opt/ranger/usersync/conf/ranger-ugsync-site.xml
```

**Force config refresh**:
```bash
# Stop container
docker stop ranger-usersync

# Remove setup marker
docker run --rm -v ranger-usersync-data:/data busybox rm /data/.setupDone

# Start container (will re-run setup)
docker start ranger-usersync
```

### Issue 3: Multi-Source Not Working

**Check logs for errors**:
```bash
docker logs ranger-usersync | grep -i error

docker logs ranger-usersync | grep -E "multi|composite"
```

**Verify configuration**:
```bash
docker exec ranger-usersync bash -c '
    grep -A 2 "ranger.usersync.sync.source.multi" /opt/ranger/usersync/conf/ranger-ugsync-site.xml
'
```

### Issue 4: File Source Not Found

**Check file exists**:
```bash
docker exec ranger-usersync ls -la /home/ranger/scripts/

docker exec ranger-usersync cat /home/ranger/scripts/ugsync-file-source.csv
```

**Copy file if missing**:
```bash
docker cp my-users.csv ranger-usersync:/home/ranger/scripts/
```

### Issue 5: Parallel Threads Not Starting

**Check thread configuration**:
```bash
docker logs ranger-usersync | grep "parallel"

# Should see:
# INFO: Configuring multi-sync source with: [...] (parallel: true)
```

**Check for errors**:
```bash
docker logs ranger-usersync | grep -i "thread" | grep -i "error"
```

---

## Performance Testing

### Test Sequential vs Parallel

**1. Sequential (baseline)**:
```xml
<property>
    <name>ranger.usersync.sync.source.parallel.enabled</name>
    <value>false</value>
</property>
```

**Measure**:
```bash
docker logs ranger-usersync | grep "Sync completed"

# Example output:
# Sync completed. Success: 3, Failures: 0 (took XXXXms)
```

**2. Parallel**:
```xml
<property>
    <name>ranger.usersync.sync.source.parallel.enabled</name>
    <value>true</value>
</property>
```

**Measure**:
```bash
docker logs ranger-usersync | grep "Successfully synced source"

# Example output:
# Successfully synced source: unix (duration: 1234ms, total syncs: 1)
# Successfully synced source: ldap.1 (duration: 5678ms, total syncs: 1)
```

---

## Clean Up

### Stop and Remove Containers

```bash
# Stop all services
docker compose \
    -f docker-compose.ranger.yml \
    -f docker-compose.ranger-usersync.yml \
    down

# Remove volumes (warning: deletes data)
docker compose \
    -f docker-compose.ranger.yml \
    -f docker-compose.ranger-usersync.yml \
    down -v

# Remove images
docker rmi ranger-usersync
docker rmi ranger
docker rmi ranger-db
```

### Clean Build Artifacts

```bash
cd dev-support/ranger-docker

# Remove built distributions
rm -rf dist/*

# Remove downloaded archives
rm -rf downloads/*.tar.gz downloads/*.tgz
```

---

## Example Test Scripts

### Script 1: Quick Multi-Source Test

```bash
#!/bin/bash
# test-multi-source.sh

set -e

echo "=== Testing Multi-Source UserSync ==="

# Build
echo "Building Ranger..."
cd ../../
mvn clean package -DskipTests
cp target/ranger-*.tar.gz dev-support/ranger-docker/dist/
cp target/version dev-support/ranger-docker/dist/

# Start
cd dev-support/ranger-docker
echo "Starting services..."
export RANGER_DB_TYPE=postgres
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml up -d

# Wait for startup
echo "Waiting for services to start..."
sleep 30

# Configure multi-source
echo "Configuring multi-source..."
docker exec ranger-usersync bash -c 'cat >> /opt/ranger/usersync/conf/ranger-ugsync-site.xml << EOF
<property>
    <name>ranger.usersync.sync.source.multi.enabled</name>
    <value>true</value>
</property>
<property>
    <name>ranger.usersync.sync.source.multi.list</name>
    <value>unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</value>
</property>
<property>
    <name>ranger.usersync.filesource.file</name>
    <value>/home/ranger/scripts/ugsync-file-source.csv</value>
</property>
EOF
'

# Restart
echo "Restarting UserSync..."
docker restart ranger-usersync
sleep 10

# Verify
echo "Checking logs..."
docker logs ranger-usersync | grep -E "multi-sync|Syncing from source"

echo "=== Test Complete ==="
```

### Script 2: Parallel Performance Test

```bash
#!/bin/bash
# test-parallel-performance.sh

set -e

echo "=== Testing Parallel Performance ==="

# Configure sequential
echo "Testing SEQUENTIAL mode..."
docker exec ranger-usersync bash -c 'cat > /opt/ranger/usersync/conf/ranger-ugsync-site.xml << EOF
<?xml version="1.0"?>
<configuration>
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
        <value>unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</value>
    </property>
</configuration>
EOF
'

docker restart ranger-usersync
sleep 15

SEQ_TIME=$(docker logs ranger-usersync | grep "Sync completed" | tail -1 | grep -oP '\(\K[0-9]+')
echo "Sequential time: ${SEQ_TIME}ms"

# Configure parallel
echo "Testing PARALLEL mode..."
docker exec ranger-usersync bash -c 'sed -i "s/<value>false<\/value>/<value>true<\/value>/" /opt/ranger/usersync/conf/ranger-ugsync-site.xml'

docker restart ranger-usersync
sleep 15

PARALLEL_TIME=$(docker logs ranger-usersync | grep "Successfully synced source" | tail -1 | grep -oP 'duration: \K[0-9]+')
echo "Parallel time: ${PARALLEL_TIME}ms"

# Compare
IMPROVEMENT=$((SEQ_TIME - PARALLEL_TIME))
PERCENT=$((IMPROVEMENT * 100 / SEQ_TIME))
echo "Improvement: ${IMPROVEMENT}ms (${PERCENT}%)"
```

---

## Next Steps

After testing in Docker, you can:

1. **Deploy to Production**: Use the same configuration in production UserSync
2. **Monitor Performance**: Compare sequential vs parallel execution times
3. **Scale Sources**: Add more LDAP/AD sources as needed
4. **Custom Sources**: Implement and test custom UserGroupSource implementations
5. **Integration Tests**: Test with real Hadoop/Hive/HBase plugins

---

## Quick Reference

| Command | Purpose |
|---------|---------|
| `docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml up -d` | Start services |
| `docker logs -f ranger-usersync` | View logs |
| `docker exec -it ranger-usersync bash` | Exec into container |
| `docker restart ranger-usersync` | Restart UserSync |
| `docker compose down` | Stop all services |

| Configuration | Purpose |
|---------------|---------|
| `ranger.usersync.sync.source.multi.enabled` | Enable multi-source |
| `ranger.usersync.sync.source.parallel.enabled` | Enable parallel execution |
| `ranger.usersync.sync.source.multi.list` | List of sources |
| `ranger.usersync.sync.source.interval.<source>` | Per-source interval |

| Log Pattern | What to Look For |
|-------------|------------------|
| `multi-sync` | Multi-source initialization |
| `parallel` | Parallel mode status |
| `Syncing from source` | Source execution (sequential) |
| `Starting sync task` | Thread start (parallel) |
| `Successfully synced source` | Successful sync with metrics |

---

## Summary

You now have everything needed to test the multi-source UserSync feature in Docker:

✅ **Environment Setup**: Docker Compose configuration  
✅ **Test Scenarios**: From single to multi-LDAP  
✅ **Configuration Examples**: Sequential and parallel  
✅ **Verification Commands**: Logs, metrics, API  
✅ **Troubleshooting**: Common issues and solutions  
✅ **Performance Testing**: Compare sequential vs parallel  

**Happy Testing!** 🚀


