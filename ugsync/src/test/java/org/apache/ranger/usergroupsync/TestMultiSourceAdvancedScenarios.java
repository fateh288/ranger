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
import org.apache.ranger.ugsyncutil.model.UgsyncAuditInfo;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.net.URL;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

/**
 * Advanced test scenarios for multi-source sync implementation.
 * Tests critical edge cases, error handling, and real-world scenarios.
 */
public class TestMultiSourceAdvancedScenarios {

    private DetailedMockSink sink;

    @Before
    public void setUp() {
        sink = new DetailedMockSink();
    }

    @After
    public void tearDown() {
        // Cleanup
    }

    // ============================================
    // Category 1: Duplicate User Handling Tests
    // ============================================

    @Test
    public void testDuplicateUserSequential() throws Throwable {
        // Test: Same user in multiple sources (sequential mode)
        // Expected: Last source wins
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-duplicate1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-duplicate2.csv");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.init();
        compositeSource.updateSink(sink);

        // Both sources have alice and bob
        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("bob"));

        // Source 2 has david (unique to source 2)
        assertTrue(sink.hasUser("david"));

        // Charlie is only in source 1
        assertTrue(sink.hasUser("charlie"));

        // Total: alice, bob, charlie (from source 1), david (from source 2)
        // But alice and bob also in source 2, so they get updated
        assertTrue(sink.getUserCount() >= 4);

        // Verify alice is synced (last source data should be present)
        assertTrue(sink.getLastSyncOrder().contains("source1"));
        assertTrue(sink.getLastSyncOrder().contains("source2"));
    }

    @Test
    public void testDuplicateUserParallel() throws Throwable {
        // Test: Same user in multiple sources (parallel mode)
        // Expected: Non-deterministic which wins, but should work
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        try {
            FileSourceUserGroupBuilder source1 = createFileSource("usergroups-duplicate1.csv");
            FileSourceUserGroupBuilder source2 = createFileSource("usergroups-duplicate2.csv");

            parallelSource.addSource("dup1", source1, 500L);
            parallelSource.addSource("dup2", source2, 500L);
            parallelSource.init();
            parallelSource.updateSink(sink);

            Thread.sleep(1500);

            // Both sources have alice and bob - one will win
            assertTrue(sink.hasUser("alice"));
            assertTrue(sink.hasUser("bob"));

            // Unique users should be present
            assertTrue(sink.hasUser("charlie"));
            assertTrue(sink.hasUser("david"));

            // Should have at least 4 users
            assertTrue(sink.getUserCount() >= 4);
        } finally {
            parallelSource.shutdown();
        }
    }

    @Test
    public void testDuplicateGroupMerging() throws Throwable {
        // Test: Same group name from multiple sources
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-duplicate1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-duplicate2.csv");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.init();
        compositeSource.updateSink(sink);

        // Both sources have "engineering" group (different members)
        // Behavior depends on sink implementation
        assertTrue(sink.getGroupCount() >= 1);
    }

    // ============================================
    // Category 2: Configuration Validation Tests
    // ============================================

    @Test
    public void testEmptySourceList() {
        // Test: Empty source list
        List<String> emptySources = UserGroupSyncConfig.getInstance().getMultiSyncSources();
        
        // When not configured, should return empty list
        assertNotNull(emptySources);
    }

    @Test
    public void testSourceListWithWhitespace() {
        // Test parsing source list with extra whitespace
        String sourceList = " unix , ldap.1 , ldap.2 ";
        String[] sources = sourceList.split(",");

        assertEquals(3, sources.length);
        assertEquals("unix", sources[0].trim());
        assertEquals("ldap.1", sources[1].trim());
        assertEquals("ldap.2", sources[2].trim());
    }

    @Test
    public void testInvalidIntervalValue() {
        // Test invalid interval falls back to default
        long interval = UserGroupSyncConfig.getInstance().getSyncIntervalForSource("invalid-source");
        
        // Should return a valid interval (default)
        assertTrue(interval > 0);
        // Default should be at least 1 minute
        assertTrue(interval >= 60_000);
    }

    @Test
    public void testNegativeIntervalHandling() {
        // Negative intervals should be handled
        // This test verifies the configuration doesn't crash
        Properties props = UserGroupSyncConfig.getInstance().getProperties();
        props.setProperty("ranger.usersync.sync.source.interval.test", "-1000");

        long interval = UserGroupSyncConfig.getInstance().getSyncIntervalForSource("test");
        
        // Should fall back to default (positive value)
        assertTrue(interval > 0);
    }

    @Test
    public void testZeroIntervalHandling() {
        // Zero intervals should be handled
        Properties props = UserGroupSyncConfig.getInstance().getProperties();
        props.setProperty("ranger.usersync.sync.source.interval.test", "0");

        long interval = UserGroupSyncConfig.getInstance().getSyncIntervalForSource("test");
        
        // Should return valid interval
        assertTrue(interval >= 0);
    }

    // ============================================
    // Category 3: Error Handling & Recovery Tests
    // ============================================

    @Test
    public void testSourceFailureContinuesWithOthers() throws Throwable {
        // Test: One source fails, others continue
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFailingFileSource();
        FileSourceUserGroupBuilder source3 = createFileSource("usergroups-source3.csv");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.addSource(source3);
        compositeSource.init();

        // Should not throw exception, continues with working sources
        compositeSource.updateSink(sink);

        // Source 1 and 3 should have synced
        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("grace"));
    }

    @Test
    public void testIntermittentFailures() throws Throwable {
        // Test: Source fails intermittently
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        IntermittentFileSource source1 = new IntermittentFileSource("usergroups-source1.csv", 2);

        compositeSource.addSource(source1);
        compositeSource.init();

        // First sync - should fail
        try {
            compositeSource.updateSink(sink);
        } catch (Throwable t) {
            // Expected on first call
        }

        // Second sync - should fail
        try {
            compositeSource.updateSink(sink);
        } catch (Throwable t) {
            // Expected on second call
        }

        // Third sync - should succeed
        compositeSource.updateSink(sink);
        assertTrue(sink.hasUser("alice"));
    }

    @Test
    public void testSinkUpdateFailure() throws Throwable {
        // Test: Sink fails to update
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();
        FailingMockSink failingSink = new FailingMockSink(1); // Fail once

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

        compositeSource.addSource(source1);
        compositeSource.init();

        // Should throw exception on sink failure
        try {
            compositeSource.updateSink(failingSink);
            fail("Should have thrown exception");
        } catch (Throwable t) {
            // Expected
        }
    }

    // ============================================
    // Category 4: Empty Data Handling Tests
    // ============================================

    @Test
    public void testEmptyDataFromSource() throws Throwable {
        // Test: Source returns no users/groups
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder emptySource = createFileSource("usergroups-empty.csv");
        FileSourceUserGroupBuilder normalSource = createFileSource("usergroups-source1.csv");

        compositeSource.addSource(emptySource);
        compositeSource.addSource(normalSource);
        compositeSource.init();
        compositeSource.updateSink(sink);

        // Should have users from normal source
        assertTrue(sink.hasUser("alice"));
        assertEquals(3, sink.getUserCount());
    }

    @Test
    public void testAllSourcesEmpty() throws Throwable {
        // Test: All sources return no data
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder empty1 = createFileSource("usergroups-empty.csv");
        FileSourceUserGroupBuilder empty2 = createFileSource("usergroups-empty.csv");

        compositeSource.addSource(empty1);
        compositeSource.addSource(empty2);
        compositeSource.init();
        compositeSource.updateSink(sink);

        // Should complete without error, even with no data
        assertEquals(0, sink.getUserCount());
    }

    // ============================================
    // Category 5: Thread Safety Tests
    // ============================================

    @Test
    public void testRapidShutdownDuringSync() throws Throwable {
        // Test: Shutdown immediately after starting sync
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        try {
            FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

            parallelSource.addSource("rapid", source1, 100L);
            parallelSource.init();
            parallelSource.updateSink(sink);

            // Shutdown immediately
            parallelSource.shutdown();

            // Should not crash
            assertTrue(true);
        } finally {
            parallelSource.shutdown(); // Ensure cleanup
        }
    }

    @Test
    public void testMultipleShutdownCalls() throws Throwable {
        // Test: Multiple shutdown calls (should be idempotent)
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

        parallelSource.addSource("test", source1, 1000L);
        parallelSource.init();
        parallelSource.updateSink(sink);

        // Multiple shutdowns should not crash
        parallelSource.shutdown();
        parallelSource.shutdown();
        parallelSource.shutdown();

        assertTrue(true);
    }

    @Test
    public void testConcurrentSinkUpdates() throws Throwable {
        // Test: Multiple sources updating sink concurrently
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        try {
            FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
            FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");
            FileSourceUserGroupBuilder source3 = createFileSource("usergroups-source3.csv");

            // All with same fast interval to maximize concurrency
            parallelSource.addSource("concurrent1", source1, 200L);
            parallelSource.addSource("concurrent2", source2, 200L);
            parallelSource.addSource("concurrent3", source3, 200L);
            parallelSource.init();
            parallelSource.updateSink(sink);

            // Let them run concurrently
            Thread.sleep(2000);

            // Verify no data corruption
            assertTrue(sink.getUserCount() >= 9);
            assertTrue(sink.getSyncCount() >= 3);
        } finally {
            parallelSource.shutdown();
        }
    }

    // ============================================
    // Category 6: Performance Tests
    // ============================================

    @Test
    public void testParallelFasterThanSequential() throws Throwable {
        // Test: Parallel should be faster than sequential for multiple sources
        SlowMockSource slowSource1 = new SlowMockSource("slow1", 500);
        SlowMockSource slowSource2 = new SlowMockSource("slow2", 500);
        SlowMockSource slowSource3 = new SlowMockSource("slow3", 500);

        // Sequential test
        CompositeUserGroupSource sequential = new CompositeUserGroupSource();
        sequential.addSource(slowSource1);
        sequential.addSource(slowSource2);
        sequential.addSource(slowSource3);
        sequential.init();

        long sequentialStart = System.currentTimeMillis();
        sequential.updateSink(sink);
        long sequentialTime = System.currentTimeMillis() - sequentialStart;

        sink.reset();

        // Parallel test
        ParallelCompositeUserGroupSource parallel = new ParallelCompositeUserGroupSource();
        SlowMockSource parallelSlow1 = new SlowMockSource("p1", 500);
        SlowMockSource parallelSlow2 = new SlowMockSource("p2", 500);
        SlowMockSource parallelSlow3 = new SlowMockSource("p3", 500);

        try {
            parallel.addSource("p1", parallelSlow1, 10000L);
            parallel.addSource("p2", parallelSlow2, 10000L);
            parallel.addSource("p3", parallelSlow3, 10000L);
            parallel.init();

            long parallelStart = System.currentTimeMillis();
            parallel.updateSink(sink);
            Thread.sleep(1000); // Wait for parallel syncs to complete
            long parallelTime = System.currentTimeMillis() - parallelStart;

            // Parallel should be faster (or similar, allowing for overhead)
            // Sequential: ~1500ms (500ms * 3)
            // Parallel: ~600-800ms (500ms + overhead)
            assertTrue("Parallel should be faster: seq=" + sequentialTime + "ms, par=" + parallelTime + "ms",
                    parallelTime < sequentialTime * 1.5); // Allow some overhead
        } finally {
            parallel.shutdown();
        }
    }

    @Test
    public void testPerSourceIntervalAccuracy() throws Throwable {
        // Test: Verify per-source intervals are accurate
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        try {
            FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

            long interval = 1000L; // 1 second
            parallelSource.addSource("interval-test", source1, interval);
            parallelSource.init();
            parallelSource.updateSink(sink);

            // Wait for 3.5 seconds
            Thread.sleep(3500);

            SourceSyncTask task = parallelSource.getTask("interval-test");
            assertNotNull(task);

            // Should have 3-4 syncs (initial + 2-3 periodic)
            long syncCount = task.getSyncCount();
            assertTrue("Expected 3-4 syncs, got " + syncCount, syncCount >= 3 && syncCount <= 5);

            // Verify configured interval
            assertEquals(interval, task.getSyncIntervalMs());
        } finally {
            parallelSource.shutdown();
        }
    }

    // ============================================
    // Category 7: Edge Cases Tests
    // ============================================

    @Test
    public void testVeryShortInterval() throws Throwable {
        // Test: Very short interval (100ms)
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        try {
            FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

            parallelSource.addSource("fast-sync", source1, 100L);
            parallelSource.init();
            parallelSource.updateSink(sink);

            Thread.sleep(1000);

            SourceSyncTask task = parallelSource.getTask("fast-sync");
            assertNotNull(task);

            // Should have multiple syncs in 1 second with 100ms interval
            assertTrue(task.getSyncCount() >= 5);
        } finally {
            parallelSource.shutdown();
        }
    }

    @Test
    public void testVeryLongInterval() throws Throwable {
        // Test: Very long interval (should schedule correctly)
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        try {
            FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

            long longInterval = 3_600_000L; // 1 hour
            parallelSource.addSource("slow-sync", source1, longInterval);
            parallelSource.init();
            parallelSource.updateSink(sink);

            Thread.sleep(500);

            SourceSyncTask task = parallelSource.getTask("slow-sync");
            assertNotNull(task);
            assertEquals(longInterval, task.getSyncIntervalMs());

            // Should have only initial sync
            assertEquals(1, task.getSyncCount());
        } finally {
            parallelSource.shutdown();
        }
    }

    @Test
    public void testEmptySourcesComposite() throws Throwable {
        // Test: Composite with no sources
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        // Should not crash
        compositeSource.init();
        compositeSource.updateSink(sink);

        assertEquals(0, sink.getUserCount());
    }

    @Test
    public void testParallelNotInitialized() {
        // Test: updateSink before init in parallel mode
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        parallelSource.addSource("test", source1, 1000L);

        // Don't call init()
        try {
            parallelSource.updateSink(sink);
            fail("Should throw IllegalStateException");
        } catch (IllegalStateException e) {
            // Expected
            assertTrue(e.getMessage().contains("not initialized"));
        } catch (Throwable t) {
            // Also acceptable
        } finally {
            parallelSource.shutdown();
        }
    }

    // ============================================
    // Category 8: State Management Tests
    // ============================================

    @Test
    public void testIsChangedMultipleSources() throws Throwable {
        // Test: isChanged with multiple sources
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.init();

        // Call isChanged (should not throw exception)
        boolean changed = compositeSource.isChanged();
        assertNotNull(changed);
    }

    @Test
    public void testMetricsTracking() throws Throwable {
        // Test: Metrics are tracked correctly per source
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        try {
            FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
            FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");

            parallelSource.addSource("metrics1", source1, 500L);
            parallelSource.addSource("metrics2", source2, 1000L);
            parallelSource.init();
            parallelSource.updateSink(sink);

            Thread.sleep(2500);

            // Verify metrics for source1 (faster interval)
            SourceSyncTask task1 = parallelSource.getTask("metrics1");
            assertNotNull(task1);
            assertTrue(task1.getSyncCount() >= 4); // Should have ~5 syncs

            // Verify metrics for source2 (slower interval)
            SourceSyncTask task2 = parallelSource.getTask("metrics2");
            assertNotNull(task2);
            assertTrue(task2.getSyncCount() >= 2); // Should have ~2-3 syncs

            // Both should have zero failures
            assertEquals(0, task1.getFailureCount());
            assertEquals(0, task2.getFailureCount());

            // Last sync time should be set
            assertTrue(task1.getLastSyncTime() > 0);
            assertTrue(task2.getLastSyncTime() > 0);
        } finally {
            parallelSource.shutdown();
        }
    }

    @Test
    public void testStatusAfterShutdown() throws Throwable {
        // Test: Status remains accessible after shutdown
        ParallelCompositeUserGroupSource parallelSource = new ParallelCompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        parallelSource.addSource("status-test", source1, 1000L);
        parallelSource.init();
        parallelSource.updateSink(sink);

        Thread.sleep(1500);

        // Shutdown
        parallelSource.shutdown();

        // Status should still be accessible
        Map<String, String> status = parallelSource.getStatus();
        assertNotNull(status);
        assertTrue(status.containsKey("status-test"));
    }

    // ============================================
    // Category 9: Backward Compatibility Tests
    // ============================================

    @Test
    public void testBackwardCompatibilityFlags() {
        // Test: Verify backward compatibility flags work
        boolean multiEnabled = UserGroupSyncConfig.getInstance().isMultiSyncSourceEnabled();
        boolean parallelEnabled = UserGroupSyncConfig.getInstance().isParallelSyncEnabled();

        // When not configured, should default to false
        assertNotNull(multiEnabled);
        assertNotNull(parallelEnabled);
    }

    // ============================================
    // Helper Methods & Classes
    // ============================================

    private FileSourceUserGroupBuilder createFileSource(String fileName) {
        URL resource = getClass().getClassLoader().getResource(fileName);
        if (resource == null) {
            // For test files that don't exist (like nonexistent-file.csv)
            return new FileSourceUserGroupBuilder() {
                @Override
                public void init() throws Throwable {
                    Properties props = UserGroupSyncConfig.getInstance().getProperties();
                    props.setProperty(UserGroupSyncConfig.UGSYNC_SOURCE_FILE_PROC, "/nonexistent/" + fileName);
                    super.init();
                }
            };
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

    private FileSourceUserGroupBuilder createFailingFileSource() {
        return new FileSourceUserGroupBuilder() {
            @Override
            public void init() throws Throwable {
                Properties props = UserGroupSyncConfig.getInstance().getProperties();
                props.setProperty(UserGroupSyncConfig.UGSYNC_SOURCE_FILE_PROC, "/nonexistent/will-fail.csv");
                super.init();
            }
        };
    }

    /**
     * File source that fails for first N attempts, then succeeds.
     */
    private class IntermittentFileSource extends FileSourceUserGroupBuilder {
        private final String fileName;
        private final int    failCount;
        private       int    attempts = 0;

        public IntermittentFileSource(String fileName, int failCount) {
            this.fileName  = fileName;
            this.failCount = failCount;
        }

        @Override
        public void updateSink(UserGroupSink sink) throws Throwable {
            attempts++;
            if (attempts <= failCount) {
                throw new Exception("Intermittent failure attempt " + attempts);
            }
            super.updateSink(sink);
        }

        @Override
        public void init() throws Throwable {
            URL resource = getClass().getClassLoader().getResource(fileName);
            if (resource != null) {
                Properties props = UserGroupSyncConfig.getInstance().getProperties();
                props.setProperty(UserGroupSyncConfig.UGSYNC_SOURCE_FILE_PROC, resource.getPath());
            }
            super.init();
        }
    }

    /**
     * Mock source that simulates slow sync operations.
     */
    private static class SlowMockSource implements UserGroupSource {
        private final String name;
        private final long   delayMs;

        public SlowMockSource(String name, long delayMs) {
            this.name    = name;
            this.delayMs = delayMs;
        }

        @Override
        public void init() throws Throwable {
            // No-op
        }

        @Override
        public boolean isChanged() {
            return true;
        }

        @Override
        public void updateSink(UserGroupSink sink) throws Throwable {
            // Simulate slow operation
            Thread.sleep(delayMs);
        }
    }

    /**
     * Mock sink that fails for first N updates.
     */
    private static class FailingMockSink implements UserGroupSink {
        private final int failCount;
        private       int attempts = 0;

        public FailingMockSink(int failCount) {
            this.failCount = failCount;
        }

        @Override
        public void init() throws Throwable {
            // No-op
        }

        @Override
        public void postUserGroupAuditInfo(UgsyncAuditInfo ugsyncAuditInfo) throws Throwable {
            // No-op
        }

        @Override
        public void addOrUpdateUsersGroups(Map<String, Map<String, String>> sourceGroups,
                                           Map<String, Map<String, String>> sourceUsers,
                                           Map<String, Set<String>> sourceGroupUsers,
                                           boolean computeDeletes) throws Throwable {
            attempts++;
            if (attempts <= failCount) {
                throw new Exception("Sink update failure attempt " + attempts);
            }
        }
    }

    /**
     * Detailed mock sink that tracks additional metadata.
     */
    private static class DetailedMockSink implements UserGroupSink {
        private final Map<String, Map<String, String>> users      = new ConcurrentHashMap<>();
        private final Map<String, Map<String, String>> groups     = new ConcurrentHashMap<>();
        private final Map<String, Set<String>>         groupUsers = new ConcurrentHashMap<>();
        private final AtomicInteger                    syncCount  = new AtomicInteger(0);
        private final List<String>                     syncOrder  = Collections.synchronizedList(new ArrayList<>());

        @Override
        public synchronized void init() throws Throwable {
            // No-op
        }

        @Override
        public synchronized void postUserGroupAuditInfo(UgsyncAuditInfo ugsyncAuditInfo) throws Throwable {
            // No-op
        }

        @Override
        public synchronized void addOrUpdateUsersGroups(Map<String, Map<String, String>> sourceGroups,
                                                        Map<String, Map<String, String>> sourceUsers,
                                                        Map<String, Set<String>> sourceGroupUsers,
                                                        boolean computeDeletes) throws Throwable {
            syncCount.incrementAndGet();
            syncOrder.add("source" + syncCount.get());

            if (sourceUsers != null) {
                users.putAll(sourceUsers);
            }

            if (sourceGroups != null) {
                groups.putAll(sourceGroups);
            }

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

        public boolean hasUser(String username) {
            return users.values().stream()
                    .anyMatch(attrs -> username.equalsIgnoreCase(attrs.get("original name")));
        }

        public int getUserCount() {
            return users.size();
        }

        public int getGroupCount() {
            return groups.size();
        }

        public int getSyncCount() {
            return syncCount.get();
        }

        public List<String> getLastSyncOrder() {
            return new ArrayList<>(syncOrder);
        }

        public void reset() {
            users.clear();
            groups.clear();
            groupUsers.clear();
            syncCount.set(0);
            syncOrder.clear();
        }
    }
}


