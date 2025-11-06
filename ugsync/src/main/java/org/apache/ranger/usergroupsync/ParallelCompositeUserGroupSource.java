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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Parallel implementation of CompositeUserGroupSource that runs each source
 * in its own thread with configurable sync intervals.
 * 
 * This enables:
 * - Parallel syncing from multiple sources
 * - Per-source sync intervals
 * - Independent sync schedules for each source
 * - Better performance for multiple slow sources
 */
public class ParallelCompositeUserGroupSource extends AbstractUserGroupSource implements UserGroupSource {
    private static final Logger LOG = LoggerFactory.getLogger(ParallelCompositeUserGroupSource.class);

    private final List<SourceConfig>       sourceConfigs = new ArrayList<>();
    private final Map<String, Thread>      sourceThreads = new HashMap<>();
    private final Map<String, SourceSyncTask> sourceTasks = new HashMap<>();
    private       ExecutorService          executor;
    private       UserGroupSink            sink;
    private       boolean                  initialized   = false;

    /**
     * Configuration for a single sync source.
     */
    public static class SourceConfig {
        private final String          sourceName;
        private final UserGroupSource source;
        private final long            syncIntervalMs;

        public SourceConfig(String sourceName, UserGroupSource source, long syncIntervalMs) {
            this.sourceName     = sourceName;
            this.source         = source;
            this.syncIntervalMs = syncIntervalMs;
        }

        public String getSourceName() {
            return sourceName;
        }

        public UserGroupSource getSource() {
            return source;
        }

        public long getSyncIntervalMs() {
            return syncIntervalMs;
        }
    }

    /**
     * Adds a sync source with its configuration.
     *
     * @param sourceName     Descriptive name for the source
     * @param source         The UserGroupSource to sync
     * @param syncIntervalMs Sync interval in milliseconds
     */
    public void addSource(String sourceName, UserGroupSource source, long syncIntervalMs) {
        if (source != null) {
            sourceConfigs.add(new SourceConfig(sourceName, source, syncIntervalMs));
            LOG.info("Added sync source: {} with interval: {}ms", sourceName, syncIntervalMs);
        }
    }

    /**
     * Adds a sync source with default interval (from main config).
     *
     * @param source the UserGroupSource to add
     */
    public void addSource(UserGroupSource source) {
        // For backward compatibility - use default interval
        addSource(source.getClass().getSimpleName(), source, 60_000L);
    }

    /**
     * Gets the list of configured sources.
     *
     * @return list of SourceConfig instances
     */
    public List<SourceConfig> getSourceConfigs() {
        return sourceConfigs;
    }

    @Override
    public void init() throws Throwable {
        if (sourceConfigs.isEmpty()) {
            LOG.warn("ParallelCompositeUserGroupSource initialized with no sources");
            return;
        }

        LOG.info("Initializing {} sync sources for parallel execution", sourceConfigs.size());

        // Initialize all sources first
        for (SourceConfig config : sourceConfigs) {
            try {
                LOG.info("Initializing source: {} ({})", config.getSourceName(), config.getSource().getClass().getName());
                config.getSource().init();
                LOG.info("Successfully initialized source: {}", config.getSourceName());
            } catch (Throwable t) {
                LOG.error("Failed to initialize source: {}", config.getSourceName(), t);
                throw t;
            }
        }

        initialized = true;
        LOG.info("All sync sources initialized successfully");
    }

    @Override
    public boolean isChanged() {
        // Return true if any source has changes
        for (SourceConfig config : sourceConfigs) {
            try {
                if (config.getSource().isChanged()) {
                    LOG.debug("Source {} has changes", config.getSourceName());
                    return true;
                }
            } catch (Throwable t) {
                LOG.error("Error checking if source {} has changed", config.getSourceName(), t);
            }
        }
        return false;
    }

    @Override
    public void updateSink(UserGroupSink sink) throws Throwable {
        if (sourceConfigs.isEmpty()) {
            LOG.warn("No sources configured for sync");
            return;
        }

        if (!initialized) {
            throw new IllegalStateException("ParallelCompositeUserGroupSource not initialized. Call init() first.");
        }

        this.sink = sink;

        // Check if we should start parallel execution
        if (executor == null || executor.isShutdown()) {
            startParallelSync();
        }

        // The actual syncing happens in background threads
        // This method just ensures the threads are running
        LOG.info("Parallel sync is running with {} source threads", sourceConfigs.size());
    }

    /**
     * Starts parallel sync threads for all sources.
     */
    private void startParallelSync() {
        LOG.info("Starting parallel sync for {} sources", sourceConfigs.size());

        // Create thread factory with descriptive names
        ThreadFactory threadFactory = new ThreadFactory() {
            private final AtomicInteger counter = new AtomicInteger(0);

            @Override
            public Thread newThread(Runnable r) {
                Thread thread = new Thread(r);
                thread.setName("RangerUserSync-Source-" + counter.incrementAndGet());
                thread.setDaemon(true);
                return thread;
            }
        };

        // Create executor for source threads
        executor = Executors.newFixedThreadPool(sourceConfigs.size(), threadFactory);

        // Start a sync task for each source
        for (SourceConfig config : sourceConfigs) {
            SourceSyncTask task = new SourceSyncTask(
                    config.getSourceName(),
                    config.getSource(),
                    sink,
                    config.getSyncIntervalMs()
            );

            sourceTasks.put(config.getSourceName(), task);

            Thread thread = new Thread(task);
            thread.setName("RangerUserSync-" + config.getSourceName());
            thread.setDaemon(true);
            sourceThreads.put(config.getSourceName(), thread);

            thread.start();

            LOG.info("Started sync thread for source: {} (interval: {}ms)",
                    config.getSourceName(), config.getSyncIntervalMs());
        }

        LOG.info("All {} source sync threads started", sourceConfigs.size());
    }

    /**
     * Stops all sync threads gracefully.
     */
    public void shutdown() {
        LOG.info("Shutting down parallel sync...");

        // Stop all tasks
        for (SourceSyncTask task : sourceTasks.values()) {
            task.stop();
        }

        // Interrupt all threads
        for (Thread thread : sourceThreads.values()) {
            if (thread.isAlive()) {
                thread.interrupt();
            }
        }

        // Shutdown executor
        if (executor != null && !executor.isShutdown()) {
            executor.shutdown();
        }

        LOG.info("Parallel sync shutdown complete");
    }

    /**
     * Gets the status of all sync tasks.
     *
     * @return map of source name to status string
     */
    public Map<String, String> getStatus() {
        Map<String, String> status = new HashMap<>();

        for (Map.Entry<String, SourceSyncTask> entry : sourceTasks.entrySet()) {
            String     sourceName = entry.getKey();
            SourceSyncTask task   = entry.getValue();

            String taskStatus = String.format(
                    "Running: %s, Syncs: %d, Failures: %d, Last Sync: %d, Interval: %dms",
                    task.isRunning(),
                    task.getSyncCount(),
                    task.getFailureCount(),
                    task.getLastSyncTime(),
                    task.getSyncIntervalMs()
            );

            status.put(sourceName, taskStatus);
        }

        return status;
    }

    /**
     * Gets a specific sync task.
     *
     * @param sourceName the source name
     * @return the SourceSyncTask or null if not found
     */
    public SourceSyncTask getTask(String sourceName) {
        return sourceTasks.get(sourceName);
    }
}


