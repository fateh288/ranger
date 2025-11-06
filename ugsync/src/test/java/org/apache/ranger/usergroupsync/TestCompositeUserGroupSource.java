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

import org.junit.Before;
import org.junit.Test;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.*;

/**
 * Unit tests for CompositeUserGroupSource.
 */
public class TestCompositeUserGroupSource {

    private CompositeUserGroupSource compositeSource;

    @Before
    public void setUp() {
        compositeSource = new CompositeUserGroupSource();
    }

    @Test
    public void testAddSource() {
        MockUserGroupSource source1 = new MockUserGroupSource("source1");
        MockUserGroupSource source2 = new MockUserGroupSource("source2");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);

        List<UserGroupSource> sources = compositeSource.getSources();
        assertEquals(2, sources.size());
        assertTrue(sources.contains(source1));
        assertTrue(sources.contains(source2));
    }

    @Test
    public void testAddNullSource() {
        compositeSource.addSource(null);

        List<UserGroupSource> sources = compositeSource.getSources();
        assertEquals(0, sources.size());
    }

    @Test
    public void testInit() throws Throwable {
        MockUserGroupSource source1 = new MockUserGroupSource("source1");
        MockUserGroupSource source2 = new MockUserGroupSource("source2");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);

        compositeSource.init();

        assertTrue(source1.isInitialized());
        assertTrue(source2.isInitialized());
    }

    @Test
    public void testInitWithEmptySources() throws Throwable {
        // Should not throw exception
        compositeSource.init();
    }

    @Test(expected = Exception.class)
    public void testInitWithFailingSource() throws Throwable {
        MockUserGroupSource source1 = new MockUserGroupSource("source1");
        MockUserGroupSource source2 = new MockUserGroupSource("source2");
        source2.setInitFailure(true);

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);

        compositeSource.init();
    }

    @Test
    public void testIsChanged() {
        MockUserGroupSource source1 = new MockUserGroupSource("source1");
        MockUserGroupSource source2 = new MockUserGroupSource("source2");

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);

        // Initially no changes
        assertFalse(compositeSource.isChanged());

        // Mark source1 as changed
        source1.setChanged(true);
        assertTrue(compositeSource.isChanged());

        // Mark source1 as not changed, source2 as changed
        source1.setChanged(false);
        source2.setChanged(true);
        assertTrue(compositeSource.isChanged());

        // No sources changed
        source2.setChanged(false);
        assertFalse(compositeSource.isChanged());
    }

    @Test
    public void testUpdateSink() throws Throwable {
        MockUserGroupSource source1 = new MockUserGroupSource("source1");
        MockUserGroupSource source2 = new MockUserGroupSource("source2");
        MockUserGroupSink   sink     = new MockUserGroupSink();

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);

        compositeSource.updateSink(sink);

        assertTrue(source1.isUpdateSinkCalled());
        assertTrue(source2.isUpdateSinkCalled());
        assertEquals(2, sink.getUpdateCount());
    }

    @Test
    public void testUpdateSinkWithEmptySources() throws Throwable {
        MockUserGroupSink sink = new MockUserGroupSink();

        // Should not throw exception
        compositeSource.updateSink(sink);

        assertEquals(0, sink.getUpdateCount());
    }

    @Test
    public void testUpdateSinkWithFailingSource() throws Throwable {
        MockUserGroupSource source1 = new MockUserGroupSource("source1");
        MockUserGroupSource source2 = new MockUserGroupSource("source2");
        MockUserGroupSource source3 = new MockUserGroupSource("source3");
        MockUserGroupSink   sink     = new MockUserGroupSink();

        source2.setUpdateSinkFailure(true);

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);
        compositeSource.addSource(source3);

        // Should continue with other sources even if one fails
        compositeSource.updateSink(sink);

        assertTrue(source1.isUpdateSinkCalled());
        assertTrue(source2.isUpdateSinkCalled());
        assertTrue(source3.isUpdateSinkCalled());
        // Sink should be updated by source1 and source3
        assertEquals(2, sink.getUpdateCount());
    }

    @Test(expected = Exception.class)
    public void testUpdateSinkAllSourcesFail() throws Throwable {
        MockUserGroupSource source1 = new MockUserGroupSource("source1");
        MockUserGroupSource source2 = new MockUserGroupSource("source2");
        MockUserGroupSink   sink     = new MockUserGroupSink();

        source1.setUpdateSinkFailure(true);
        source2.setUpdateSinkFailure(true);

        compositeSource.addSource(source1);
        compositeSource.addSource(source2);

        compositeSource.updateSink(sink);
    }

    /**
     * Mock implementation of UserGroupSource for testing.
     */
    private static class MockUserGroupSource implements UserGroupSource {
        private final String  name;
        private       boolean initialized;
        private       boolean changed;
        private       boolean updateSinkCalled;
        private       boolean initFailure;
        private       boolean updateSinkFailure;

        public MockUserGroupSource(String name) {
            this.name = name;
        }

        @Override
        public void init() throws Throwable {
            if (initFailure) {
                throw new Exception("Init failed for " + name);
            }
            initialized = true;
        }

        @Override
        public boolean isChanged() {
            return changed;
        }

        @Override
        public void updateSink(UserGroupSink sink) throws Throwable {
            updateSinkCalled = true;
            if (updateSinkFailure) {
                throw new Exception("UpdateSink failed for " + name);
            }
            // Simulate updating the sink
            ((MockUserGroupSink) sink).incrementUpdateCount();
        }

        public boolean isInitialized() {
            return initialized;
        }

        public void setChanged(boolean changed) {
            this.changed = changed;
        }

        public boolean isUpdateSinkCalled() {
            return updateSinkCalled;
        }

        public void setInitFailure(boolean initFailure) {
            this.initFailure = initFailure;
        }

        public void setUpdateSinkFailure(boolean updateSinkFailure) {
            this.updateSinkFailure = updateSinkFailure;
        }

        public String getName() {
            return name;
        }
    }

    /**
     * Mock implementation of UserGroupSink for testing.
     */
    private static class MockUserGroupSink implements UserGroupSink {
        private int updateCount = 0;

        @Override
        public void init() throws Throwable {
            // Do nothing
        }

        @Override
        public void postUserGroupAuditInfo(org.apache.ranger.ugsyncutil.model.UgsyncAuditInfo ugsyncAuditInfo) throws Throwable {
            // Do nothing
        }

        @Override
        public void addOrUpdateUsersGroups(Map<String, Map<String, String>> sourceGroups,
                                           Map<String, Map<String, String>> sourceUsers,
                                           Map<String, Set<String>> sourceGroupUsers,
                                           boolean computeDeletes) throws Throwable {
            // Do nothing
        }

        public void incrementUpdateCount() {
            updateCount++;
        }

        public int getUpdateCount() {
            return updateCount;
        }
    }
}

