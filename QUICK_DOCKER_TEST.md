# Quick Docker Test - Multi-Source UserSync

## 🚀 Quick Start (5 Minutes)

### 1. Build & Copy Artifacts
```bash
cd /Users/fateh.singh/Desktop/Ranger_Apache_Forked/ranger
mvn clean package -DskipTests
cp target/ranger-*.tar.gz dev-support/ranger-docker/dist/
cp target/version dev-support/ranger-docker/dist/
cd dev-support/ranger-docker
```

### 2. Start Services
```bash
export RANGER_DB_TYPE=postgres
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml up -d
```

### 3. Wait for Startup (30 seconds)
```bash
# Watch logs
docker logs -f ranger-usersync
```

### 4. Access Ranger Admin
- **URL**: http://localhost:6080
- **User**: admin
- **Pass**: rangerR0cks!

---

## 🧪 Test Multi-Source (Sequential)

### Configure
```bash
docker exec -it ranger-usersync bash
```

Inside container:
```bash
cat >> /opt/ranger/usersync/conf/ranger-ugsync-site.xml << 'EOF'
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

exit
```

### Restart & Verify
```bash
docker restart ranger-usersync
sleep 10
docker logs ranger-usersync | grep -E "multi-sync|Syncing from source"
```

**Expected Output**:
```
INFO: Configuring multi-sync source with: [unix, org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder] (parallel: false)
INFO: Starting sync from 2 sources
INFO: Successfully synced from source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
INFO: Successfully synced from source: org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder
INFO: Sync completed. Success: 2, Failures: 0
```

---

## ⚡ Test Parallel Mode

### Enable Parallel
```bash
docker exec -it ranger-usersync bash
```

Inside container:
```bash
vi /opt/ranger/usersync/conf/ranger-ugsync-site.xml
```

Add:
```xml
<property>
    <name>ranger.usersync.sync.source.parallel.enabled</name>
    <value>true</value>
</property>

<property>
    <name>ranger.usersync.sync.source.interval.unix</name>
    <value>300000</value>
</property>

<property>
    <name>ranger.usersync.sync.source.interval.org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</name>
    <value>600000</value>
</property>
```

Exit and restart:
```bash
exit
docker restart ranger-usersync
```

### Verify Parallel
```bash
docker logs ranger-usersync | grep -E "parallel|thread|Starting sync task"
```

**Expected Output**:
```
INFO: Configuring multi-sync source with: [...] (parallel: true)
INFO: Starting parallel sync for 2 sources
INFO: Started sync thread for source: unix (interval: 300000ms)
INFO: Started sync thread for source: org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder (interval: 600000ms)
INFO: Starting sync task for source: unix (interval: 300000ms)
INFO: Successfully synced source: unix (duration: XXXms, total syncs: 1)
```

---

## 📊 Useful Commands

### View Logs
```bash
# Follow logs
docker logs -f ranger-usersync

# Last 50 lines
docker logs --tail 50 ranger-usersync

# Search logs
docker logs ranger-usersync | grep "multi-sync"
docker logs ranger-usersync | grep "parallel"
docker logs ranger-usersync | grep "error"
```

### Check Configuration
```bash
# View config
docker exec ranger-usersync cat /opt/ranger/usersync/conf/ranger-ugsync-site.xml

# Check multi-source setting
docker exec ranger-usersync grep -A 2 "multi.enabled" /opt/ranger/usersync/conf/ranger-ugsync-site.xml

# Check parallel setting
docker exec ranger-usersync grep -A 2 "parallel.enabled" /opt/ranger/usersync/conf/ranger-ugsync-site.xml
```

### Check Users in Ranger
```bash
# Via API
curl -u admin:rangerR0cks! http://localhost:6080/service/xusers/users | jq '.vXUsers[] | {name: .name}'

# Or open browser: http://localhost:6080 → Settings → Users/Groups/Roles
```

### Manage Container
```bash
# Restart
docker restart ranger-usersync

# Stop
docker stop ranger-usersync

# Start
docker start ranger-usersync

# Exec into container
docker exec -it ranger-usersync bash

# View processes
docker exec ranger-usersync ps aux | grep ranger
```

---

## 🛑 Stop & Clean Up

```bash
# Stop services
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml down

# Stop and remove volumes (DELETES DATA)
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml down -v

# Remove images
docker rmi ranger-usersync ranger ranger-db
```

---

## 🐛 Troubleshooting

### Container Exits Immediately
```bash
# Check logs
docker logs ranger-usersync

# Check if Ranger Admin is running
docker ps | grep ranger

# Restart
docker restart ranger-usersync
```

### Configuration Not Working
```bash
# Verify config file
docker exec ranger-usersync cat /opt/ranger/usersync/conf/ranger-ugsync-site.xml

# Check for XML errors
docker exec ranger-usersync xmllint /opt/ranger/usersync/conf/ranger-ugsync-site.xml

# Force re-setup
docker stop ranger-usersync
docker start ranger-usersync
```

### File Not Found
```bash
# Check file exists
docker exec ranger-usersync ls -la /home/ranger/scripts/

# View file content
docker exec ranger-usersync cat /home/ranger/scripts/ugsync-file-source.csv

# Copy file to container
docker cp my-users.csv ranger-usersync:/home/ranger/scripts/
```

---

## 📝 Test Checklist

- [ ] Build successful
- [ ] Container starts
- [ ] Ranger Admin accessible
- [ ] Single source works (baseline)
- [ ] Multi-source sequential works
- [ ] Multi-source parallel works
- [ ] Per-source intervals work
- [ ] Users visible in Ranger Admin
- [ ] Logs show expected messages

---

## 🎯 What to Look For in Logs

### Single Source (Baseline)
```
INFO: initializing source: org.apache.ranger.unixusersync.process.UnixUserGroupBuilder
```

### Multi-Source Sequential
```
INFO: Configuring multi-sync source with: [...] (parallel: false)
INFO: Starting sync from N sources
INFO: Successfully synced from source: ...
INFO: Sync completed. Success: N, Failures: 0
```

### Multi-Source Parallel
```
INFO: Configuring multi-sync source with: [...] (parallel: true)
INFO: Starting parallel sync for N sources
INFO: Started sync thread for source: ... (interval: XXXms)
INFO: Starting sync task for source: ... (interval: XXXms)
INFO: Successfully synced source: ... (duration: XXXms, total syncs: N)
```

---

## 🔗 More Information

- **Full Docker Guide**: `DOCKER_TESTING_GUIDE.md`
- **Architecture**: `USERSYNC_ARCHITECTURE_DIAGRAMS.md`
- **Flow Explanation**: `USERSYNC_FLOW_GUIDE.md`
- **Developer Guide**: `DEVELOPER_ONBOARDING_GUIDE.md`
- **Quick Start**: `QUICK_START_MULTI_SYNC.md`

---

## 💡 One-Liner Tests

### Test Sequential Multi-Source
```bash
cd dev-support/ranger-docker && export RANGER_DB_TYPE=postgres && docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml up -d && sleep 30 && docker exec ranger-usersync bash -c 'cat >> /opt/ranger/usersync/conf/ranger-ugsync-site.xml << EOF
<property><name>ranger.usersync.sync.source.multi.enabled</name><value>true</value></property>
<property><name>ranger.usersync.sync.source.multi.list</name><value>unix,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder</value></property>
<property><name>ranger.usersync.filesource.file</name><value>/home/ranger/scripts/ugsync-file-source.csv</value></property>
EOF
' && docker restart ranger-usersync && sleep 10 && docker logs ranger-usersync | grep -E "multi-sync|Success"
```

### Check Everything is Working
```bash
docker logs ranger-usersync | tail -50 | grep -E "INFO|ERROR|multi|parallel|Success"
```

---

**Ready to test! 🚀**

Quick command to start testing:
```bash
cd dev-support/ranger-docker
export RANGER_DB_TYPE=postgres
docker compose -f docker-compose.ranger.yml -f docker-compose.ranger-usersync.yml up -d
```

Then follow the sections above! 👆


