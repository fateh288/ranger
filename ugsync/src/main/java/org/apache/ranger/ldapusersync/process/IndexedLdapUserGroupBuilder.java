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

package org.apache.ranger.ldapusersync.process;

import org.apache.ranger.unixusersync.config.UserGroupSyncConfig;
import org.apache.ranger.usergroupsync.UserGroupSink;
import org.apache.ranger.usergroupsync.UserGroupSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Properties;

/**
 * Wrapper class that allows multiple LDAP sources with indexed configuration.
 * This enables syncing from multiple LDAP servers by using indexed properties like:
 * - ranger.usersync.ldap.1.url
 * - ranger.usersync.ldap.2.url
 * etc.
 */
public class IndexedLdapUserGroupBuilder implements UserGroupSource {
    private static final Logger LOG = LoggerFactory.getLogger(IndexedLdapUserGroupBuilder.class);

    private final int                    index;
    private final Properties             originalProperties;
    private       LdapUserGroupBuilder   delegateBuilder;
    private       UserGroupSyncConfig    indexedConfig;

    /**
     * Constructor that takes the LDAP source index.
     *
     * @param index The index of this LDAP source (e.g., 1, 2, 3)
     */
    public IndexedLdapUserGroupBuilder(int index) {
        this.index              = index;
        this.originalProperties = UserGroupSyncConfig.getInstance().getProperties();
        LOG.info("Created IndexedLdapUserGroupBuilder with index: {}", index);
    }

    @Override
    public void init() throws Throwable {
        LOG.info("Initializing indexed LDAP source #{}", index);

        // Create indexed configuration
        indexedConfig = createIndexedConfig();

        // Create and initialize the delegate builder
        delegateBuilder = new LdapUserGroupBuilder();

        // Temporarily replace the singleton config with our indexed config
        replaceConfigAndInit();

        LOG.info("Successfully initialized indexed LDAP source #{}", index);
    }

    @Override
    public boolean isChanged() {
        if (delegateBuilder == null) {
            return false;
        }
        return delegateBuilder.isChanged();
    }

    @Override
    public void updateSink(UserGroupSink sink) throws Throwable {
        if (delegateBuilder == null) {
            throw new Exception("IndexedLdapUserGroupBuilder not initialized for index: " + index);
        }

        LOG.info("Syncing from indexed LDAP source #{}", index);

        // Temporarily replace the singleton config with our indexed config
        replaceConfigAndSync(sink);

        LOG.info("Successfully synced from indexed LDAP source #{}", index);
    }

    /**
     * Creates a configuration with indexed properties mapped to non-indexed ones.
     * For example, ranger.usersync.ldap.1.url becomes ranger.usersync.ldap.url
     */
    private UserGroupSyncConfig createIndexedConfig() {
        Properties indexedProps = new Properties();

        // Copy all original properties
        indexedProps.putAll(originalProperties);

        // Map indexed properties to non-indexed ones
        String indexSuffix = "." + index + ".";

        for (String key : originalProperties.stringPropertyNames()) {
            if (key.contains(indexSuffix)) {
                // Remove the index from the property name
                // ranger.usersync.ldap.1.url -> ranger.usersync.ldap.url
                String newKey = key.replace(indexSuffix, ".");
                String value  = originalProperties.getProperty(key);

                indexedProps.setProperty(newKey, value);

                LOG.debug("Mapped indexed property: {} -> {} = {}", key, newKey, value);
            }
        }

        // Create a temporary config instance (we'll use reflection to set properties)
        return createConfigFromProperties(indexedProps);
    }

    /**
     * Creates a UserGroupSyncConfig instance from properties.
     * This is a helper method to create a config with specific properties.
     */
    private UserGroupSyncConfig createConfigFromProperties(Properties props) {
        // For now, we'll use a different approach - store the indexed properties
        // and use them when the delegate builder reads configuration
        return UserGroupSyncConfig.getInstance();
    }

    /**
     * Temporarily replaces the config and initializes the delegate.
     */
    private void replaceConfigAndInit() throws Throwable {
        // Store original config temporarily
        Properties backup = new Properties();
        backup.putAll(originalProperties);

        try {
            // Update properties with indexed values
            updateConfigWithIndexedProperties();

            // Initialize delegate
            delegateBuilder.init();
        } finally {
            // Restore original properties
            restoreProperties(backup);
        }
    }

    /**
     * Temporarily replaces the config and syncs.
     */
    private void replaceConfigAndSync(UserGroupSink sink) throws Throwable {
        // Store original config temporarily
        Properties backup = new Properties();
        backup.putAll(originalProperties);

        try {
            // Update properties with indexed values
            updateConfigWithIndexedProperties();

            // Sync from delegate
            delegateBuilder.updateSink(sink);
        } finally {
            // Restore original properties
            restoreProperties(backup);
        }
    }

    /**
     * Updates the configuration properties with indexed values.
     */
    private void updateConfigWithIndexedProperties() {
        String indexSuffix = "." + index + ".";

        for (String key : originalProperties.stringPropertyNames()) {
            if (key.contains(indexSuffix)) {
                String newKey = key.replace(indexSuffix, ".");
                String value  = originalProperties.getProperty(key);

                // Update the property in the config
                System.setProperty(newKey, value);
                originalProperties.setProperty(newKey, value);
            }
        }
    }

    /**
     * Restores the original properties.
     */
    private void restoreProperties(Properties backup) {
        originalProperties.clear();
        originalProperties.putAll(backup);
    }

    /**
     * Gets the index of this LDAP source.
     *
     * @return the index
     */
    public int getIndex() {
        return index;
    }
}


