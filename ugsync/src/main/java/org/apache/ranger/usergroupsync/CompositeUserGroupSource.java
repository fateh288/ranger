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

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

/**
 * Composite implementation of UserGroupSource that allows syncing from multiple sources.
 * This enables scenarios where users and groups need to be synced from both Unix and LDAP
 * sources simultaneously.
 */
public class CompositeUserGroupSource extends AbstractUserGroupSource implements UserGroupSource {
    private static final Logger LOG = LoggerFactory.getLogger(CompositeUserGroupSource.class);

    private final List<UserGroupSource> sources = new ArrayList<>();

    /**
     * Adds a sync source to the composite.
     *
     * @param source the UserGroupSource to add
     */
    public void addSource(UserGroupSource source) {
        if (source != null) {
            sources.add(source);
            LOG.info("Added sync source: {}", source.getClass().getName());
        }
    }

    /**
     * Gets the list of configured sources.
     *
     * @return list of UserGroupSource instances
     */
    public List<UserGroupSource> getSources() {
        return sources;
    }

    @Override
    public void init() throws Throwable {
        if (sources.isEmpty()) {
            LOG.warn("CompositeUserGroupSource initialized with no sources");
            return;
        }

        LOG.info("Initializing {} sync sources", sources.size());

        for (UserGroupSource source : sources) {
            try {
                LOG.info("Initializing source: {}", source.getClass().getName());
                source.init();
                LOG.info("Successfully initialized source: {}", source.getClass().getName());
            } catch (Throwable t) {
                LOG.error("Failed to initialize source: {}", source.getClass().getName(), t);
                throw t;
            }
        }

        LOG.info("All sync sources initialized successfully");
    }

    @Override
    public boolean isChanged() {
        // Return true if any source has changes
        for (UserGroupSource source : sources) {
            try {
                if (source.isChanged()) {
                    LOG.debug("Source {} has changes", source.getClass().getName());
                    return true;
                }
            } catch (Throwable t) {
                LOG.error("Error checking if source {} has changed", source.getClass().getName(), t);
            }
        }
        return false;
    }

    @Override
    public void updateSink(UserGroupSink sink) throws Throwable {
        if (sources.isEmpty()) {
            LOG.warn("No sources configured for sync");
            return;
        }

        LOG.info("Starting sync from {} sources", sources.size());

        int successCount = 0;
        int failureCount = 0;

        for (UserGroupSource source : sources) {
            try {
                LOG.info("Syncing from source: {}", source.getClass().getName());
                source.updateSink(sink);
                successCount++;
                LOG.info("Successfully synced from source: {}", source.getClass().getName());
            } catch (Throwable t) {
                failureCount++;
                LOG.error("Failed to sync from source: {}", source.getClass().getName(), t);
                // Continue with other sources even if one fails
            }
        }

        LOG.info("Sync completed. Success: {}, Failures: {}", successCount, failureCount);

        if (successCount == 0 && failureCount > 0) {
            throw new Exception("All sync sources failed");
        }
    }
}


