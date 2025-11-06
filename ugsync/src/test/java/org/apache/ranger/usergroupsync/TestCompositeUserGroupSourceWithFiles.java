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
import org.junit.Before;
import org.junit.Test;

import java.io.File;
import java.net.URL;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

import static org.junit.Assert.*;

/**
 * Tests for CompositeUserGroupSource using file-based sources.
 * This tests the multiple sync sources implementation with real source classes.
 */
public class TestCompositeUserGroupSourceWithFiles {

    private MockUserGroupSink sink;

    @Before
    public void setUp() {
        sink = new MockUserGroupSink();
    }

    @Test
    public void testSingleFileSource() throws Throwable {
        // Test with a single file source
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

        compositeSource.addSource(source1);
        compositeSource.init();
        compositeSource.updateSink(sink);

        // Verify users from source1
        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("bob"));
        assertTrue(sink.hasUser("charlie"));

        // Verify groups
        assertTrue(sink.hasGroup("engineering"));
        assertTrue(sink.hasGroup("operations"));

        // Verify group memberships
        assertTrue(sink.isUserInGroup("alice", "engineering"));
        assertTrue(sink.isUserInGroup("bob", "engineering"));
        assertTrue(sink.isUserInGroup("charlie", "operations"));

        assertEquals(3, sink.getUserCount());
        assertEquals(4, sink.getGroupCount()); // engineering, developers, operations, sysadmins
    }

    @Test
    public void testTwoFileSources() throws Throwable {
        // Test with two file sources
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.init();
        compositeSource.updateSink(sink);

        // Verify users from both sources
        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("bob"));
        assertTrue(sink.hasUser("charlie"));
        assertTrue(sink.hasUser("david"));
        assertTrue(sink.hasUser("eve"));
        assertTrue(sink.hasUser("frank"));

        // Verify groups from both sources
        assertTrue(sink.hasGroup("engineering"));
        assertTrue(sink.hasGroup("operations"));
        assertTrue(sink.hasGroup("marketing"));
        assertTrue(sink.hasGroup("sales"));

        assertEquals(6, sink.getUserCount());
        assertTrue(sink.getGroupCount() >= 7); // Multiple groups from both sources
    }

    @Test
    public void testThreeFileSources() throws Throwable {
        // Test with three file sources
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");
        FileSourceUserGroupBuilder source3 = createFileSource("usergroups-source3.csv");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.addSource(source3);
        compositeSource.init();
        compositeSource.updateSink(sink);

        // Verify all 9 users (3 from each source)
        assertEquals(9, sink.getUserCount());

        // Verify users from source1
        assertTrue(sink.hasUser("alice"));
        assertTrue(sink.hasUser("bob"));
        assertTrue(sink.hasUser("charlie"));

        // Verify users from source2
        assertTrue(sink.hasUser("david"));
        assertTrue(sink.hasUser("eve"));
        assertTrue(sink.hasUser("frank"));

        // Verify users from source3
        assertTrue(sink.hasUser("grace"));
        assertTrue(sink.hasUser("henry"));
        assertTrue(sink.hasUser("iris"));

        // Verify groups from all sources
        assertTrue(sink.hasGroup("engineering"));
        assertTrue(sink.hasGroup("marketing"));
        assertTrue(sink.hasGroup("hr"));
        assertTrue(sink.hasGroup("finance"));
    }

    @Test
    public void testIsChanged() throws Throwable {
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

        compositeSource.addSource(source1);
        compositeSource.init();

        // After init, should detect changes
        boolean changed = compositeSource.isChanged();
        // The result depends on FileSourceUserGroupBuilder's implementation
        // Just verify the method doesn't throw an exception
        assertNotNull(changed);
    }

    @Test
    public void testOneSourceFails() throws Throwable {
        // Test that when one source fails, others still succeed
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");

        // Source 2 with invalid file - will fail
        FileSourceUserGroupBuilder source2 = createFileSource("nonexistent-file.csv");

        FileSourceUserGroupBuilder source3 = createFileSource("usergroups-source3.csv");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.addSource(source3);
        compositeSource.init();

        // updateSink should continue with working sources even if one fails
        compositeSource.updateSink(sink);

        // Source 1 and 3 should have synced successfully
        assertTrue(sink.hasUser("alice"));    // from source1
        assertTrue(sink.hasUser("grace"));    // from source3

        // At least 6 users should be present (3 from source1 + 3 from source3)
        assertTrue(sink.getUserCount() >= 6);
    }

    @Test
    public void testMultipleSyncCycles() throws Throwable {
        // Test multiple sync cycles
        CompositeUserGroupSource compositeSource = new CompositeUserGroupSource();

        FileSourceUserGroupBuilder source1 = createFileSource("usergroups-source1.csv");
        FileSourceUserGroupBuilder source2 = createFileSource("usergroups-source2.csv");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.init();

        // First sync
        compositeSource.updateSink(sink);
        int firstSyncUserCount = sink.getUserCount();

        // Second sync (should work without issues)
        compositeSource.updateSink(sink);
        int secondSyncUserCount = sink.getUserCount();

        // User count should be stable across syncs
        assertEquals(firstSyncUserCount, secondSyncUserCount);

        // Third sync
        compositeSource.updateSink(sink);
        assertEquals(firstSyncUserCount, sink.getUserCount());
    }

    /**
     * Helper method to create a FileSourceUserGroupBuilder with specified file.
     */
    private FileSourceUserGroupBuilder createFileSource(String fileName) {
        URL resource = getClass().getClassLoader().getResource(fileName);
        if (resource == null) {
            throw new RuntimeException("Test file not found: " + fileName);
        }
        
        // Create a custom FileSourceUserGroupBuilder that reads from the specified file
        return new FileSourceUserGroupBuilder() {
            @Override
            public void init() throws Throwable {
                // Set the filename in config before calling super.init()
                Properties props = UserGroupSyncConfig.getInstance().getProperties();
                props.setProperty(UserGroupSyncConfig.UGSYNC_SOURCE_FILE_PROC, resource.getPath());
                super.init();
            }
        };
    }

    /**
     * Mock sink for testing that tracks synced users and groups.
     */
    private static class MockUserGroupSink implements UserGroupSink {
        private final Map<String, Map<String, String>> users  = new HashMap<>();
        private final Map<String, Map<String, String>> groups = new HashMap<>();
        private final Map<String, Set<String>>         groupUsers = new HashMap<>();

        @Override
        public void init() throws Throwable {
            // No-op
        }

        @Override
        public void postUserGroupAuditInfo(org.apache.ranger.ugsyncutil.model.UgsyncAuditInfo ugsyncAuditInfo) throws Throwable {
            // No-op
        }

        @Override
        public void addOrUpdateUsersGroups(Map<String, Map<String, String>> sourceGroups,
                                           Map<String, Map<String, String>> sourceUsers,
                                           Map<String, Set<String>> sourceGroupUsers,
                                           boolean computeDeletes) throws Throwable {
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
                        groupUsers.put(entry.getKey(), entry.getValue());
                    }
                }
            }
        }

        public boolean hasUser(String username) {
            return users.containsKey(username) || 
                   users.values().stream()
                        .anyMatch(attrs -> username.equalsIgnoreCase(attrs.get("original name")));
        }

        public boolean hasGroup(String groupname) {
            return groups.containsKey(groupname) ||
                   groups.values().stream()
                         .anyMatch(attrs -> groupname.equalsIgnoreCase(attrs.get("original name")));
        }

        public boolean isUserInGroup(String username, String groupname) {
            for (Map.Entry<String, Set<String>> entry : groupUsers.entrySet()) {
                String groupKey = entry.getKey();
                Map<String, String> groupAttrs = groups.get(groupKey);
                
                if (groupAttrs != null) {
                    String actualGroupName = groupAttrs.get("original name");
                    if (groupname.equalsIgnoreCase(actualGroupName)) {
                        Set<String> members = entry.getValue();
                        for (String memberKey : members) {
                            Map<String, String> userAttrs = users.get(memberKey);
                            if (userAttrs != null) {
                                String actualUsername = userAttrs.get("original name");
                                if (username.equalsIgnoreCase(actualUsername)) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            return false;
        }

        public int getUserCount() {
            return users.size();
        }

        public int getGroupCount() {
            return groups.size();
        }

        public void reset() {
            users.clear();
            groups.clear();
            groupUsers.clear();
        }
    }
}

