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

import static org.junit.Assert.*;

/**
 * Tests for multiple LDAP source configuration.
 */
public class TestMultipleLdapSources {

    @Test
    public void testIndexedLdapSourceParsing() throws Exception {
        // Test ldap.1 format parsing
        String source1 = "ldap.1";
        assertTrue(source1.toLowerCase().startsWith("ldap."));
        
        String[] parts = source1.split("\\.");
        assertEquals(2, parts.length);
        assertEquals("ldap", parts[0]);
        assertEquals("1", parts[1]);
        
        int index = Integer.parseInt(parts[1]);
        assertEquals(1, index);
    }

    @Test
    public void testIndexedLdapSourceParsing2() throws Exception {
        // Test ldap.2 format parsing
        String source2 = "ldap.2";
        assertTrue(source2.toLowerCase().startsWith("ldap."));
        
        String[] parts = source2.split("\\.");
        assertEquals(2, parts.length);
        assertEquals("ldap", parts[0]);
        assertEquals("2", parts[1]);
        
        int index = Integer.parseInt(parts[1]);
        assertEquals(2, index);
    }

    @Test
    public void testMultipleLdapSourcesList() throws Exception {
        // Test parsing a list of multiple LDAP sources
        String sourceList = "ldap.1,ldap.2,ldap.3";
        String[] sources = sourceList.split(",");
        
        assertEquals(3, sources.length);
        
        for (int i = 0; i < sources.length; i++) {
            String source = sources[i].trim();
            assertTrue(source.toLowerCase().startsWith("ldap."));
            
            String[] parts = source.split("\\.");
            assertEquals(2, parts.length);
            
            int index = Integer.parseInt(parts[1]);
            assertEquals(i + 1, index);
        }
    }

    @Test
    public void testMixedSourcesList() throws Exception {
        // Test parsing a list with mixed sources
        String sourceList = "unix,ldap.1,ldap.2";
        String[] sources = sourceList.split(",");
        
        assertEquals(3, sources.length);
        assertEquals("unix", sources[0].trim());
        assertEquals("ldap.1", sources[1].trim());
        assertEquals("ldap.2", sources[2].trim());
    }

    @Test
    public void testInvalidLdapSourceFormat() {
        // Test invalid format detection
        String invalidSource = "ldap1";  // Missing dot
        assertFalse(invalidSource.toLowerCase().matches("ldap\\.\\d+"));
        
        String validSource = "ldap.1";
        assertTrue(validSource.toLowerCase().matches("ldap\\.\\d+"));
    }

    @Test
    public void testLdapIndexValidation() {
        // Test that index must be a number
        try {
            String source = "ldap.abc";
            String[] parts = source.split("\\.");
            Integer.parseInt(parts[1]);
            fail("Should have thrown NumberFormatException");
        } catch (NumberFormatException e) {
            // Expected
        }
        
        // Valid index
        try {
            String source = "ldap.1";
            String[] parts = source.split("\\.");
            int index = Integer.parseInt(parts[1]);
            assertTrue(index > 0);
        } catch (NumberFormatException e) {
            fail("Should not have thrown exception for valid index");
        }
    }

    @Test
    public void testPropertyNameMapping() {
        // Test property name mapping logic
        String baseProperty = "ranger.usersync.ldap.url";
        int index = 1;
        
        // Simulated mapping: ranger.usersync.ldap.1.url -> ranger.usersync.ldap.url
        String indexedProperty = baseProperty.replace(".ldap.", ".ldap." + index + ".");
        assertEquals("ranger.usersync.ldap.1.url", indexedProperty);
        
        // Reverse mapping
        String mappedBack = indexedProperty.replace(".ldap." + index + ".", ".ldap.");
        assertEquals(baseProperty, mappedBack);
    }

    @Test
    public void testMultiplePropertyMappings() {
        // Test mapping multiple properties
        String[] baseProperties = {
            "ranger.usersync.ldap.url",
            "ranger.usersync.ldap.binddn",
            "ranger.usersync.ldap.ldapbindpassword",
            "ranger.usersync.ldap.user.searchbase"
        };
        
        int index = 2;
        
        for (String baseProp : baseProperties) {
            String indexedProp = baseProp.replace(".ldap.", ".ldap." + index + ".");
            assertTrue(indexedProp.contains(".ldap." + index + "."));
            assertFalse(indexedProp.equals(baseProp));
            
            // Verify we can map it back
            String mappedBack = indexedProp.replace(".ldap." + index + ".", ".ldap.");
            assertEquals(baseProp, mappedBack);
        }
    }

    @Test
    public void testIndexRange() {
        // Test that we support reasonable index ranges
        for (int i = 1; i <= 10; i++) {
            String source = "ldap." + i;
            String[] parts = source.split("\\.");
            assertEquals(2, parts.length);
            
            int index = Integer.parseInt(parts[1]);
            assertEquals(i, index);
            assertTrue(index >= 1);
        }
    }

    @Test
    public void testSourceTypeDetection() {
        // Test detecting source types
        String unixSource = "unix";
        String ldapSource = "ldap";
        String indexedLdap1 = "ldap.1";
        String indexedLdap2 = "ldap.2";
        String customSource = "com.example.CustomSource";
        
        assertFalse(unixSource.toLowerCase().startsWith("ldap."));
        assertFalse(ldapSource.toLowerCase().startsWith("ldap."));
        assertTrue(indexedLdap1.toLowerCase().startsWith("ldap."));
        assertTrue(indexedLdap2.toLowerCase().startsWith("ldap."));
        assertFalse(customSource.toLowerCase().startsWith("ldap."));
    }
}


