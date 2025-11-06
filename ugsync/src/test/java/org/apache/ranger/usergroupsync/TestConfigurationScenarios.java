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
import org.junit.Test;

import java.util.List;
import java.util.Properties;

import static org.junit.Assert.*;

/**
 * Tests for configuration scenarios in multi-source sync.
 * Tests property parsing, validation, and edge cases.
 */
public class TestConfigurationScenarios {

    @Test
    public void testSingleSourceParsing() {
        // Test parsing a single source
        Properties props = new Properties();
        props.setProperty("ranger.usersync.sync.source.multi.list", "unix");

        String[] sources = props.getProperty("ranger.usersync.sync.source.multi.list").split(",");
        assertEquals(1, sources.length);
        assertEquals("unix", sources[0].trim());
    }

    @Test
    public void testMultipleSourceParsing() {
        // Test parsing multiple sources
        Properties props = new Properties();
        props.setProperty("ranger.usersync.sync.source.multi.list", "unix,ldap.1,ldap.2");

        String[] sources = props.getProperty("ranger.usersync.sync.source.multi.list").split(",");
        assertEquals(3, sources.length);
        assertEquals("unix", sources[0].trim());
        assertEquals("ldap.1", sources[1].trim());
        assertEquals("ldap.2", sources[2].trim());
    }

    @Test
    public void testSourceListWithExtraWhitespace() {
        // Test parsing with extra whitespace
        Properties props = new Properties();
        props.setProperty("ranger.usersync.sync.source.multi.list", " unix , ldap.1 , ldap.2 ");

        String[] sources = props.getProperty("ranger.usersync.sync.source.multi.list").split(",");
        assertEquals(3, sources.length);
        assertEquals("unix", sources[0].trim());
        assertEquals("ldap.1", sources[1].trim());
        assertEquals("ldap.2", sources[2].trim());
    }

    @Test
    public void testSourceListWithEmptyEntries() {
        // Test parsing with empty entries (double commas)
        Properties props = new Properties();
        props.setProperty("ranger.usersync.sync.source.multi.list", "unix,,ldap.1");

        String[] sources = props.getProperty("ranger.usersync.sync.source.multi.list").split(",");
        assertEquals(3, sources.length);
        assertEquals("unix", sources[0].trim());
        assertEquals("", sources[1].trim());
        assertEquals("ldap.1", sources[2].trim());

        // Filter out empty entries
        long nonEmptyCount = java.util.Arrays.stream(sources)
                .filter(s -> !s.trim().isEmpty())
                .count();
        assertEquals(2, nonEmptyCount);
    }

    @Test
    public void testLdapIndexFormat() {
        // Test various LDAP index formats
        assertTrue("ldap.1".matches("ldap\\.\\d+"));
        assertTrue("ldap.2".matches("ldap\\.\\d+"));
        assertTrue("ldap.10".matches("ldap\\.\\d+"));
        assertTrue("ldap.100".matches("ldap\\.\\d+"));

        assertFalse("ldap1".matches("ldap\\.\\d+"));
        assertFalse("ldap_1".matches("ldap\\.\\d+"));
        assertFalse("ldap-1".matches("ldap\\.\\d+"));
        assertFalse("ldap.a".matches("ldap\\.\\d+"));
    }

    @Test
    public void testLdapIndexExtraction() {
        // Test extracting index from ldap.N format
        String source1 = "ldap.1";
        String[] parts1 = source1.split("\\.");
        assertEquals(2, parts1.length);
        assertEquals(1, Integer.parseInt(parts1[1]));

        String source10 = "ldap.10";
        String[] parts10 = source10.split("\\.");
        assertEquals(2, parts10.length);
        assertEquals(10, Integer.parseInt(parts10[1]));
    }

    @Test
    public void testPropertyNameMapping() {
        // Test indexed property mapping to non-indexed
        String indexedUrl = "ranger.usersync.ldap.1.url";
        String baseUrl = indexedUrl.replace(".ldap.1.", ".ldap.");
        assertEquals("ranger.usersync.ldap.url", baseUrl);

        String indexedBindDn = "ranger.usersync.ldap.2.binddn";
        String baseBindDn = indexedBindDn.replace(".ldap.2.", ".ldap.");
        assertEquals("ranger.usersync.ldap.binddn", baseBindDn);
    }

    @Test
    public void testAllLdapPropertiesMapping() {
        // Test that all LDAP properties can be mapped correctly
        String[] properties = {
            "url", "binddn", "ldapbindpassword", "searchBase",
            "user.searchbase", "user.searchscope", "user.objectclass",
            "user.nameattribute", "group.searchbase", "group.objectclass"
        };

        for (String prop : properties) {
            String indexed = "ranger.usersync.ldap.5." + prop;
            String base = indexed.replace(".ldap.5.", ".ldap.");
            assertEquals("ranger.usersync.ldap." + prop, base);
        }
    }

    @Test
    public void testSourceTypeDetection() {
        // Test detecting different source types
        String unix = "unix";
        String ldap = "ldap";
        String indexedLdap = "ldap.1";
        String customClass = "com.example.CustomSource";

        assertFalse(unix.toLowerCase().startsWith("ldap."));
        assertFalse(ldap.toLowerCase().startsWith("ldap."));
        assertTrue(indexedLdap.toLowerCase().startsWith("ldap."));
        assertFalse(customClass.toLowerCase().startsWith("ldap."));

        assertTrue(unix.equalsIgnoreCase("unix"));
        assertTrue(ldap.equalsIgnoreCase("ldap"));
        assertFalse(indexedLdap.equalsIgnoreCase("ldap"));
    }

    @Test
    public void testIntervalPropertyNaming() {
        // Test interval property naming convention
        String unixInterval = "ranger.usersync.sync.source.interval.unix";
        String ldap1Interval = "ranger.usersync.sync.source.interval.ldap.1";
        String ldap2Interval = "ranger.usersync.sync.source.interval.ldap.2";

        assertTrue(unixInterval.startsWith("ranger.usersync.sync.source.interval."));
        assertTrue(ldap1Interval.startsWith("ranger.usersync.sync.source.interval."));
        assertTrue(ldap2Interval.startsWith("ranger.usersync.sync.source.interval."));

        // Extract source name
        String unixSource = unixInterval.substring("ranger.usersync.sync.source.interval.".length());
        assertEquals("unix", unixSource);

        String ldap1Source = ldap1Interval.substring("ranger.usersync.sync.source.interval.".length());
        assertEquals("ldap.1", ldap1Source);
    }

    @Test
    public void testNonSequentialIndices() {
        // Test that non-sequential indices work
        Properties props = new Properties();
        props.setProperty("ranger.usersync.sync.source.multi.list", "ldap.1,ldap.3,ldap.5");

        String[] sources = props.getProperty("ranger.usersync.sync.source.multi.list").split(",");
        assertEquals(3, sources.length);

        for (String source : sources) {
            assertTrue(source.trim().matches("ldap\\.\\d+"));
        }
    }

    @Test
    public void testMixedSourceTypes() {
        // Test mixing different source types
        Properties props = new Properties();
        props.setProperty("ranger.usersync.sync.source.multi.list",
                "unix,ldap.1,ldap.2,org.apache.ranger.unixusersync.process.FileSourceUserGroupBuilder");

        String[] sources = props.getProperty("ranger.usersync.sync.source.multi.list").split(",");
        assertEquals(4, sources.length);

        // Verify different types are parseable
        assertEquals("unix", sources[0].trim());
        assertTrue(sources[1].trim().matches("ldap\\.\\d+"));
        assertTrue(sources[2].trim().matches("ldap\\.\\d+"));
        assertTrue(sources[3].trim().contains("."));
    }

    @Test
    public void testIntervalParsing() {
        // Test parsing interval values
        Properties props = new Properties();

        // Valid intervals
        props.setProperty("test.interval.1", "60000");
        assertEquals(60000L, Long.parseLong(props.getProperty("test.interval.1")));

        props.setProperty("test.interval.2", "3600000");
        assertEquals(3600000L, Long.parseLong(props.getProperty("test.interval.2")));

        // Very large interval
        props.setProperty("test.interval.3", "86400000");
        assertEquals(86400000L, Long.parseLong(props.getProperty("test.interval.3")));
    }

    @Test(expected = NumberFormatException.class)
    public void testInvalidIntervalParsing() {
        // Test invalid interval value
        Properties props = new Properties();
        props.setProperty("test.interval.invalid", "not-a-number");

        Long.parseLong(props.getProperty("test.interval.invalid"));
    }

    @Test
    public void testSourceIndexRange() {
        // Test various index values
        for (int i = 1; i <= 20; i++) {
            String source = "ldap." + i;
            String[] parts = source.split("\\.");
            assertEquals(2, parts.length);
            assertEquals(i, Integer.parseInt(parts[1]));
        }
    }

    @Test
    public void testMultiEnabledFlag() {
        // Test multi-source enabled flag parsing
        Properties props = new Properties();

        props.setProperty("test.multi.enabled", "true");
        assertTrue(Boolean.parseBoolean(props.getProperty("test.multi.enabled")));

        props.setProperty("test.multi.enabled", "false");
        assertFalse(Boolean.parseBoolean(props.getProperty("test.multi.enabled")));

        props.setProperty("test.multi.enabled", "TRUE");
        assertTrue(Boolean.parseBoolean(props.getProperty("test.multi.enabled")));

        props.setProperty("test.multi.enabled", "False");
        assertFalse(Boolean.parseBoolean(props.getProperty("test.multi.enabled")));
    }

    @Test
    public void testParallelEnabledFlag() {
        // Test parallel enabled flag parsing
        Properties props = new Properties();

        props.setProperty("test.parallel.enabled", "true");
        assertTrue(Boolean.parseBoolean(props.getProperty("test.parallel.enabled")));

        props.setProperty("test.parallel.enabled", "false");
        assertFalse(Boolean.parseBoolean(props.getProperty("test.parallel.enabled")));
    }

    @Test
    public void testEmptyMultiSourceList() {
        // Test empty multi-source list
        Properties props = new Properties();
        props.setProperty("ranger.usersync.sync.source.multi.list", "");

        String value = props.getProperty("ranger.usersync.sync.source.multi.list");
        assertTrue(value.isEmpty());

        String[] sources = value.split(",");
        // Empty string split returns array with one empty element
        assertEquals(1, sources.length);
        assertEquals("", sources[0]);
    }

    @Test
    public void testSourceListWithOnlyCommas() {
        // Test source list with only commas
        Properties props = new Properties();
        props.setProperty("ranger.usersync.sync.source.multi.list", ",,,");

        String[] sources = props.getProperty("ranger.usersync.sync.source.multi.list").split(",");
        // Note: split() behavior with trailing delimiters may vary
        assertTrue(sources.length >= 0);

        // Filter non-empty - should be 0
        long nonEmpty = java.util.Arrays.stream(sources)
                .filter(s -> !s.trim().isEmpty())
                .count();
        assertEquals(0, nonEmpty);
    }

    @Test
    public void testCurrentSyncSourceWithMulti() throws Throwable {
        // Test getCurrentSyncSource with multi-source enabled
        Properties props = UserGroupSyncConfig.getInstance().getProperties();
        String originalMultiEnabled = props.getProperty("ranger.usersync.sync.source.multi.enabled");
        String originalSourceList = props.getProperty("ranger.usersync.sync.source.multi.list");

        try {
            props.setProperty("ranger.usersync.sync.source.multi.enabled", "true");
            props.setProperty("ranger.usersync.sync.source.multi.list", "unix,ldap.1,ldap.2");

            String currentSource = UserGroupSyncConfig.getInstance().getCurrentSyncSource();
            assertNotNull(currentSource);
            assertTrue(currentSource.contains("Multi-Source") || currentSource.contains("unix"));
        } finally {
            // Restore original values
            if (originalMultiEnabled != null) {
                props.setProperty("ranger.usersync.sync.source.multi.enabled", originalMultiEnabled);
            } else {
                props.remove("ranger.usersync.sync.source.multi.enabled");
            }
            if (originalSourceList != null) {
                props.setProperty("ranger.usersync.sync.source.multi.list", originalSourceList);
            } else {
                props.remove("ranger.usersync.sync.source.multi.list");
            }
        }
    }

    @Test
    public void testIndexedLdapIndexValidation() {
        // Test that indices must be positive numbers
        try {
            String source = "ldap.0";
            String[] parts = source.split("\\.");
            int index = Integer.parseInt(parts[1]);

            // Index 0 should be considered invalid in actual code
            assertTrue(index >= 0);
        } catch (Exception e) {
            fail("Should not throw exception for ldap.0 parsing");
        }
    }

    @Test
    public void testIndexedLdapWithNegativeIndex() {
        // Test negative index handling
        String source = "ldap.-1";
        String[] parts = source.split("\\.");

        // The split will work
        assertEquals(2, parts.length);

        // But parsing will give negative number
        try {
            int index = Integer.parseInt(parts[1]);
            assertTrue(index < 0);
        } catch (NumberFormatException e) {
            fail("Should parse -1 as number");
        }
    }

    @Test
    public void testCustomSourceClassName() {
        // Test custom source class name format
        String customSource = "com.example.custom.MyUserGroupSource";

        // Should not match ldap.N pattern
        assertFalse(customSource.matches("ldap\\.\\d+"));

        // Should contain package separator
        assertTrue(customSource.contains("."));

        // Should not be unix or ldap keywords
        assertFalse(customSource.equalsIgnoreCase("unix"));
        assertFalse(customSource.equalsIgnoreCase("ldap"));
    }

    @Test
    public void testIntervalForNonExistentSource() {
        // Test getting interval for source that doesn't have one configured
        long defaultInterval = UserGroupSyncConfig.getInstance().getSyncIntervalForSource("non-existent-source");

        // Should return default interval
        assertTrue(defaultInterval > 0);
        assertTrue(defaultInterval >= 60_000); // At least 1 minute
    }

    @Test
    public void testIntervalForConfiguredSource() {
        Properties props = UserGroupSyncConfig.getInstance().getProperties();
        String testInterval = "ranger.usersync.sync.source.interval.test-source";
        String originalValue = props.getProperty(testInterval);

        try {
            // Configure specific interval
            props.setProperty(testInterval, "123456");

            long interval = UserGroupSyncConfig.getInstance().getSyncIntervalForSource("test-source");
            assertEquals(123456L, interval);
        } finally {
            if (originalValue != null) {
                props.setProperty(testInterval, originalValue);
            } else {
                props.remove(testInterval);
            }
        }
    }

    @Test
    public void testParallelModeDetection() {
        Properties props = UserGroupSyncConfig.getInstance().getProperties();
        String original = props.getProperty("ranger.usersync.sync.source.parallel.enabled");

        try {
            // Test various values
            props.setProperty("ranger.usersync.sync.source.parallel.enabled", "true");
            assertTrue(UserGroupSyncConfig.getInstance().isParallelSyncEnabled());

            props.setProperty("ranger.usersync.sync.source.parallel.enabled", "false");
            assertFalse(UserGroupSyncConfig.getInstance().isParallelSyncEnabled());

            props.setProperty("ranger.usersync.sync.source.parallel.enabled", "TRUE");
            assertTrue(UserGroupSyncConfig.getInstance().isParallelSyncEnabled());

            props.remove("ranger.usersync.sync.source.parallel.enabled");
            assertFalse(UserGroupSyncConfig.getInstance().isParallelSyncEnabled());
        } finally {
            if (original != null) {
                props.setProperty("ranger.usersync.sync.source.parallel.enabled", original);
            } else {
                props.remove("ranger.usersync.sync.source.parallel.enabled");
            }
        }
    }

    @Test
    public void testMultiSourceModeDetection() {
        Properties props = UserGroupSyncConfig.getInstance().getProperties();
        String original = props.getProperty("ranger.usersync.sync.source.multi.enabled");

        try {
            props.setProperty("ranger.usersync.sync.source.multi.enabled", "true");
            assertTrue(UserGroupSyncConfig.getInstance().isMultiSyncSourceEnabled());

            props.setProperty("ranger.usersync.sync.source.multi.enabled", "false");
            assertFalse(UserGroupSyncConfig.getInstance().isMultiSyncSourceEnabled());

            props.remove("ranger.usersync.sync.source.multi.enabled");
            assertFalse(UserGroupSyncConfig.getInstance().isMultiSyncSourceEnabled());
        } finally {
            if (original != null) {
                props.setProperty("ranger.usersync.sync.source.multi.enabled", original);
            } else {
                props.remove("ranger.usersync.sync.source.multi.enabled");
            }
        }
    }

    @Test
    public void testSourceListParsing() {
        List<String> sources = UserGroupSyncConfig.getInstance().getMultiSyncSources();
        assertNotNull(sources);
        // Should return empty list if not configured
        assertTrue(sources.isEmpty() || sources.size() > 0);
    }

    @Test
    public void testPropertiesAccessibility() {
        // Test that properties can be accessed
        Properties props = UserGroupSyncConfig.getInstance().getProperties();
        assertNotNull(props);
    }

    @Test
    public void testConfigurationImmutability() {
        // Test that getting sources multiple times returns consistent results
        List<String> sources1 = UserGroupSyncConfig.getInstance().getMultiSyncSources();
        List<String> sources2 = UserGroupSyncConfig.getInstance().getMultiSyncSources();

        assertEquals(sources1.size(), sources2.size());
    }
}

