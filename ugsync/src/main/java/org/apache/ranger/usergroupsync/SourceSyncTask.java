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

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A task that runs a UserGroupSource sync in its own thread with configurable interval.
 * Each source can have its own sync frequency independent of other sources.
 */
public class SourceSyncTask implements Runnable {
    private static final Logger LOG = LoggerFactory.getLogger(SourceSyncTask.class);

    private final String          sourceName;
    private final UserGroupSource source;
    private final UserGroupSink   sink;
    private final long            syncIntervalMs;
    private final AtomicBoolean   running = new AtomicBoolean(true);
    private final AtomicLong      lastSyncTime = new AtomicLong(0);
    private final AtomicLong      syncCount = new AtomicLong(0);
    private final AtomicLong      failureCount = new AtomicLong(0);

    /**
     * Creates a new sync task for a source.
     *
     * @param sourceName     Descriptive name for logging
     * @param source         The UserGroupSource to sync
     * @param sink           The sink to sync to
     * @param syncIntervalMs Sync interval in milliseconds
     */
    public SourceSyncTask(String sourceName, UserGroupSource source, UserGroupSink sink, long syncIntervalMs) {
        this.sourceName     = sourceName;
        this.source         = source;
        this.sink           = sink;
        this.syncIntervalMs = syncIntervalMs;
    }

    @Override
    public void run() {
        LOG.info("Starting sync task for source: {} (interval: {}ms)", sourceName, syncIntervalMs);

        try {
            // Initial sync - run immediately
            performSync();

            // Periodic sync loop
            while (running.get()) {
                try {
                    Thread.sleep(syncIntervalMs);
                } catch (InterruptedException e) {
                    LOG.info("Sync task interrupted for source: {}", sourceName);
                    Thread.currentThread().interrupt();
                    break;
                }

                if (running.get()) {
                    performSync();
                }
            }
        } catch (Throwable t) {
            LOG.error("Sync task failed for source: {}", sourceName, t);
        } finally {
            LOG.info("Sync task stopped for source: {} (total syncs: {}, failures: {})",
                    sourceName, syncCount.get(), failureCount.get());
        }
    }

    /**
     * Performs a single sync operation.
     */
    private void performSync() {
        if (!running.get()) {
            return;
        }

        long startTime = System.currentTimeMillis();

        try {
            LOG.debug("Starting sync for source: {}", sourceName);

            source.updateSink(sink);

            long duration = System.currentTimeMillis() - startTime;
            lastSyncTime.set(System.currentTimeMillis());
            syncCount.incrementAndGet();

            LOG.info("Successfully synced source: {} (duration: {}ms, total syncs: {})",
                    sourceName, duration, syncCount.get());
        } catch (Throwable t) {
            long duration = System.currentTimeMillis() - startTime;
            failureCount.incrementAndGet();

            LOG.error("Failed to sync source: {} (duration: {}ms, total failures: {})",
                    sourceName, duration, failureCount.get(), t);
        }
    }

    /**
     * Stops this sync task.
     */
    public void stop() {
        LOG.info("Stopping sync task for source: {}", sourceName);
        running.set(false);
    }

    /**
     * Checks if this task is still running.
     *
     * @return true if running
     */
    public boolean isRunning() {
        return running.get();
    }

    /**
     * Gets the source name.
     *
     * @return source name
     */
    public String getSourceName() {
        return sourceName;
    }

    /**
     * Gets the sync interval in milliseconds.
     *
     * @return sync interval
     */
    public long getSyncIntervalMs() {
        return syncIntervalMs;
    }

    /**
     * Gets the last sync time (epoch millis).
     *
     * @return last sync time
     */
    public long getLastSyncTime() {
        return lastSyncTime.get();
    }

    /**
     * Gets the total number of successful syncs.
     *
     * @return sync count
     */
    public long getSyncCount() {
        return syncCount.get();
    }

    /**
     * Gets the total number of failed syncs.
     *
     * @return failure count
     */
    public long getFailureCount() {
        return failureCount.get();
    }

    /**
     * Gets the source.
     *
     * @return the UserGroupSource
     */
    public UserGroupSource getSource() {
        return source;
    }
}


