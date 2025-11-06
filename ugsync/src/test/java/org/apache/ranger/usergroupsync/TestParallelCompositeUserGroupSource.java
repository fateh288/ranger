/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.ranger.usergroupsync;

import org.apache.ranger.unixusersync.config.UserGroupSyncConfig;
import org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.net.URL;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

/**
 * Tests for ParallelCompositeUserGroupSource.
 * Tests parallel execution with per-source intervals.
 */
public class TestParallelCompositeUserGroupSource {

    private ThreadSafeMockSink sink;
    private ParallelCompositeUserGroupSource parallelSource;

    @Before
    public void setUp() {
        sink = new ThreadSafeMockSink();
        parallelSource = new ParallelCompositeUserGroupSource();
    }

    @After
    public void tearDown() {
        if (parallelSource != null) {
            parallelSource.shutdown();
        }
    }

    @Test
    public void testSingleSourceParallel() throws Throwable {
        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

        parallelSource.addSource("source1", source1, 1000L); // 1 second interval
        parallelSource.init();
        parallelSource.updateSink(sink);

        // Wait for initial sync
        Thread.sleep(2000);

        // Verify users were synced
        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("bob"));
        assertTrue(sink.hasUser("charlie"));

        assertEquals(3, sink.getUserCount());
    }

    @Test
    public void testTwoSourcesParallel() throws Throwable {
        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");

        parallelSource.addSource("source1", source1, 1000L);
        parallelSource.addSource("source2", source2, 1000L);
        parallelSource.init();
        parallelSource.updateSink(sink);

        // Wait for initial syncs
        Thread.sleep(2000);

        // Verify users from both sources
        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("david"));

        assertEquals(6, sink.getUserCount());
    }

    @Test
    public void testThreeSourcesParallel() throws Throwable {
        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");
        FileSourceUserGroupBuilder source3 = createFileSource("usergroups-source3.csv");

        parallelSource.addSource("source1", source1, 1000L);
        parallelSource.addSource("source2", source2, 1000L);
        parallelSource.addSource("source3", source3, 1000L);
        parallelSource.init();
        parallelSource.updateSink(sink);

        // Wait for initial syncs
        Thread.sleep(2000);

        // Verify all 9 users
        assertEquals(9, sink.getUserCount());

        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("david"));
        assertTrue(sink.hasUser("grace"));
    }

    @Test
    public void testDifferentIntervals() throws Throwable {
        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");

        // Different intervals
        parallelSource.addSource("source1-fast", source1, 500L);   // 0.5 seconds
        parallelSource.addSource("source2-slow", source2, 2000L);  // 2 seconds
        parallelSource.init();
        parallelSource.updateSink(sink);

        // Wait and verify source1 syncs more frequently
        Thread.sleep(3000);

        // Both sources should have synced
        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("david"));

        // Verify status
        Map<String, String> status = parallelSource.getStatus();
        assertNotNull(status.get("source1-fast"));
        assertNotNull(status.get("source2-slow"));
    }

    @Test
    public void testPeriodicSync() throws Throwable {
        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

        parallelSource.addSource("source1", source1, 1000L);
        parallelSource.init();
        parallelSource.updateSink(sink);

        // Wait for multiple sync cycles
        Thread.sleep(3500);

        // Verify syncs happened multiple times
        SourceSyncTask task = parallelSource.getTask("source1");
        assertNotNull(task);
        assertTrue(task.getSyncCount() >= 3); // At least 3 syncs in 3.5 seconds with 1-second interval
        assertEquals(0, task.getFailureCount());
    }

    @Test
    public void testShutdown() throws Throwable {
        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

        parallelSource.addSource("source1", source1, 500L);
        parallelSource.init();
        parallelSource.updateSink(sink);

        Thread.sleep(1000);

        // Shutdown
        parallelSource.shutdown();

        // Verify task stopped
        SourceSyncTask task = parallelSource.getTask("source1");
        assertNotNull(task);

        // Wait a bit to ensure shutdown
        Thread.sleep(1000);
        assertFalse(task.isRunning());
    }

    @Test
    public void testGetStatus() throws Throwable {
        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");

        parallelSource.addSource("engineering", source1, 1000L);
        parallelSource.addSource("marketing", source2, 2000L);
        parallelSource.init();
        parallelSource.updateSink(sink);

        Thread.sleep(1500);

        Map<String, String> status = parallelSource.getStatus();
        assertEquals(2, status.size());
        assertTrue(status.containsKey("engineering"));
        assertTrue(status.containsKey("marketing"));

        // Verify status contains expected information
        String engStatus = status.get("engineering");
        assertTrue(engStatus.contains("Running"));
        assertTrue(engStatus.contains("Syncs"));
        assertTrue(engStatus.contains("Interval: 1000ms"));
    }

    @Test
    public void testConcurrentAccess() throws Throwable {
        // Test that concurrent syncs from multiple sources work correctly
        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");
        FileSourceUserGroupBuilder source3 = createFileSource("usergroups-source3.csv");

        // All with same fast interval to maximize concurrent access
        parallelSource.addSource("src1", source1, 500L);
        parallelSource.addSource("src2", source2, 500L);
        parallelSource.addSource("src3", source3, 500L);
        parallelSource.init();
        parallelSource.updateSink(sink);

        // Run for a bit to test concurrent access
        Thread.sleep(2000);

        // All users should be present despite concurrent writes
        assertEquals(9, sink.getUserCount());

        // No sync failures should occur
        assertEquals(0, parallelSource.getTask("src1").getFailureCount());
        assertEquals(0, parallelSource.getTask("src2").getFailureCount());
        assertEquals(0, parallelSource.getTask("src3").getFailureCount());
    }

    /**
     * Helper method to create FileSourceUserGroupBuilder for specified file.
     */
    private FileSourceUserGroupBuilder createFileSource(String fileName) {
        URL resource = getClass().getClassLoader().getResource(fileName);
        if (resource == null) {
            throw new RuntimeException("Test file not found: " + fileName);
        }
        
        return new FileSourceUserGroupBuilder() {
            @Override
            public void init() throws Throwable {
                Properties props = UserGroupSyncConfig.getInstance().getProperties();
                props.setProperty(UserGroupSyncConfig.UGSYNC_SOURCE_FILE_PROC, resource.getPath());
                super.init();
            }
        };
    }

    /**
     * Thread-safe mock sink for parallel testing.
     */
    private static class ThreadSafeMockSink implements UserGroupSink {
        private final Map<String, Map<String, String>> users      = new HashMap<>();
        private final Map<String, Map<String, String>> groups     = new HashMap<>();
        private final Map<String, Set<String>>         groupUsers = new HashMap<>();
        private final AtomicInteger                    syncCount  = new AtomicInteger(0);

        @Override
        public synchronized void init() throws Throwable {
            // No-op
        }

        @Override
        public synchronized void postUserGroupAuditInfo(org.apache.ranger.ugsyncutil.model.UgsyncAuditInfo ugsyncAuditInfo) throws Throwable {
            // No-op
        }

        @Override
        public synchronized void addOrUpdateUsersGroups(Map<String, Map<String, String>> sourceGroups,
                                                        Map<String, Map<String, String>> sourceUsers,
                                                        Map<String, Set<String>> sourceGroupUsers,
                                                        boolean computeDeletes) throws Throwable {
            syncCount.incrementAndGet();

            // Merge users
            if (sourceUsers != null) {
                users.putAll(sourceUsers);
            }

            // Merge groups
            if (sourceGroups != null) {
                groups.putAll(sourceGroups);
            }

            // Merge group-user mappings
            if (sourceGroupUsers != null) {
                for (Map.Entry<String, Set<String>> entry : sourceGroupUsers.entrySet()) {
                    if (groupUsers.containsKey(entry.getKey())) {
                        groupUsers.get(entry.getKey()).addAll(entry.getValue());
                    } else {
                        groupUsers.put(entry.getKey(), new HashSet<>(entry.getValue()));
                    }
                }
            }
        }

        public synchronized boolean hasUser(String username) {
            return users.values().stream()
                    .anyMatch(attrs -> username.equalsIgnoreCase(attrs.get("original name")));
        }

        public synchronized int getUserCount() {
            return users.size();
        }

        public synchronized int getSyncCount() {
            return syncCount.get();
        }
    }
}

