/*
 * The MIT License
 *
 * Copyright (c) 2026, Jenkins project contributors.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package com.cloudbees.plugins.credentials;

import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.PendingApproval;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.RestrictionKey;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.RuntimeApproval;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.BulkChange;
import hudson.XmlFile;
import hudson.model.Saveable;
import hudson.model.listeners.SaveableListener;
import hudson.security.ACL;
import hudson.security.ACLContext;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;
import jenkins.model.Jenkins;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * Dedicated runtime persistence store ({@code $JENKINS_HOME/credentialsApproval.xml}) for
 * runtime-granted credential approvals and pending first-use approval requests.
 *
 * <p>Kept completely separate from {@link CredentialsApprovalConfiguration} so that JCasC reloads,
 * stale System Configuration form submissions, and job {@code config.xml} saves never clobber
 * runtime approvals.
 */
@Restricted(NoExternalUse.class)
final class CredentialsApprovalState implements Saveable {

    private static final Logger LOGGER = Logger.getLogger(CredentialsApprovalState.class.getName());
    private static final String STATE_FILE_NAME = "credentialsApproval.xml";
    static final int DEFAULT_MAX_PENDING_APPROVALS = 1000;
    static final long DEFAULT_PENDING_EXPIRY_MILLIS = TimeUnit.DAYS.toMillis(30);

    /**
     * Persisted runtime approvals granted outside JCasC.
     */
    private List<RuntimeApproval> approvedItems;

    /**
     * Persisted pending first-use approval requests.
     */
    private List<PendingApproval> pendingApprovals;

    /**
     * Immutable lock-free snapshot rebuilt atomically on every load and mutation.
     */
    private transient volatile Snapshot snapshot = Snapshot.EMPTY;

    private transient volatile int maxPendingApprovals = DEFAULT_MAX_PENDING_APPROVALS;
    private transient volatile long pendingExpiryMillis = DEFAULT_PENDING_EXPIRY_MILLIS;

    CredentialsApprovalState() {
        // Loaded via CredentialsApprovalConfiguration#load()
    }

    @CheckForNull
    static XmlFile getConfigFile() {
        Jenkins jenkins = Jenkins.getInstanceOrNull();
        if (jenkins == null) {
            return null;
        }
        return new XmlFile(Jenkins.XSTREAM2, new File(jenkins.getRootDir(), STATE_FILE_NAME));
    }

    void setMaxPendingApprovals(int maxPendingApprovals) {
        if (maxPendingApprovals < 1) {
            throw new IllegalArgumentException("maxPendingApprovals must be >= 1");
        }
        this.maxPendingApprovals = maxPendingApprovals;
    }

    int getMaxPendingApprovals() {
        return maxPendingApprovals;
    }

    void setPendingExpiryMillis(long pendingExpiryMillis) {
        if (pendingExpiryMillis < 0) {
            throw new IllegalArgumentException("pendingExpiryMillis must be >= 0");
        }
        this.pendingExpiryMillis = pendingExpiryMillis;
    }

    long getPendingExpiryMillis() {
        return pendingExpiryMillis;
    }

    synchronized void load() {
        XmlFile xml = getConfigFile();
        if (xml == null || !xml.exists()) {
            this.approvedItems = new ArrayList<>();
            this.pendingApprovals = new ArrayList<>();
            this.snapshot = Snapshot.EMPTY;
            return;
        }
        List<RuntimeApproval> prevApproved = this.approvedItems;
        List<PendingApproval> prevPending = this.pendingApprovals;
        Snapshot prevSnapshot = this.snapshot;
        this.approvedItems = null;
        this.pendingApprovals = null;
        try {
            xml.unmarshal(this);
        } catch (IOException | RuntimeException e) {
            LOGGER.log(Level.SEVERE,
                    "Failed to load " + xml + "; preserving previous runtime approval state (fail-closed)", e);
            this.approvedItems = prevApproved != null ? new ArrayList<>(prevApproved) : new ArrayList<>();
            this.pendingApprovals = prevPending != null ? new ArrayList<>(prevPending) : new ArrayList<>();
            this.snapshot = prevSnapshot;
            return;
        }
        Snapshot loaded = Snapshot.of(this.approvedItems, this.pendingApprovals, pendingExpiryMillis, System.currentTimeMillis());
        this.approvedItems = new ArrayList<>(loaded.approvedItems);
        this.pendingApprovals = new ArrayList<>(loaded.pendingApprovals);
        this.snapshot = loaded;
    }

    @Override
    public synchronized void save() throws IOException {
        if (BulkChange.contains(this)) {
            return;
        }
        XmlFile xml = getConfigFile();
        if (xml == null) {
            return;
        }
        xml.write(this);
        SaveableListener.fireOnChange(this, xml);
    }

    @NonNull
    Snapshot getSnapshot() {
        return snapshot;
    }

    synchronized boolean approve(@NonNull String provider,
                                 @NonNull String storeContext,
                                 @NonNull String credentialId,
                                 @NonNull String itemFullName) {
        ApprovalKey key = new ApprovalKey(provider, storeContext, credentialId, itemFullName);
        if (snapshot.approvedKeySet.contains(key)) {
            if (snapshot.pendingKeySet.contains(key)) {
                removePendingInternal(key, false);
            }
            return false;
        }
        List<RuntimeApproval> nextApproved = new ArrayList<>(snapshot.approvedItems.size() + 1);
        nextApproved.addAll(snapshot.approvedItems);
        nextApproved.add(new RuntimeApproval(provider, storeContext, credentialId, itemFullName, System.currentTimeMillis()));

        List<PendingApproval> nextPending = prunePendingMatching(
                snapshot.pendingApprovals, provider, storeContext, credentialId, itemFullName);
        updateSnapshot(nextApproved, nextPending, false);
        return true;
    }

    synchronized boolean revoke(@NonNull String provider,
                                @NonNull String storeContext,
                                @NonNull String credentialId,
                                @NonNull String itemFullName) {
        ApprovalKey key = new ApprovalKey(provider, storeContext, credentialId, itemFullName);
        if (!snapshot.approvedKeySet.contains(key)) {
            return false;
        }
        List<RuntimeApproval> nextApproved = new ArrayList<>(snapshot.approvedItems.size());
        for (RuntimeApproval a : snapshot.approvedItems) {
            if (!key.equals(new ApprovalKey(a.getProvider(), a.getStoreContext(), a.getCredentialId(), a.getItemFullName()))) {
                nextApproved.add(a);
            }
        }
        updateSnapshot(nextApproved, snapshot.pendingApprovals, false);
        return true;
    }

    synchronized boolean approvePending(@NonNull String provider,
                                        @NonNull String storeContext,
                                        @NonNull String credentialId,
                                        @NonNull String itemFullName) {
        ApprovalKey key = new ApprovalKey(provider, storeContext, credentialId, itemFullName);
        if (!snapshot.pendingKeySet.contains(key)) {
            return false;
        }
        approve(provider, storeContext, credentialId, itemFullName);
        return true;
    }

    synchronized boolean rejectPending(@NonNull String provider,
                                       @NonNull String storeContext,
                                       @NonNull String credentialId,
                                       @NonNull String itemFullName) {
        ApprovalKey key = new ApprovalKey(provider, storeContext, credentialId, itemFullName);
        if (!snapshot.pendingKeySet.contains(key)) {
            return false;
        }
        removePendingInternal(key, false);
        return true;
    }

    void recordPendingIfAbsent(@NonNull String provider,
                               @NonNull String storeContext,
                               @NonNull String credentialId,
                               @NonNull String itemFullName,
                               boolean inheritParentApprovals,
                               @CheckForNull String requester,
                               @CheckForNull String buildUrl,
                               @CheckForNull String buildDisplayName) {
        ApprovalKey key = new ApprovalKey(provider, storeContext, credentialId, itemFullName);
        long now = System.currentTimeMillis();
        synchronized (this) {
            Snapshot locked = this.snapshot;
            if (locked.isApproved(new RestrictionKey(provider, storeContext, credentialId), itemFullName, inheritParentApprovals)) {
                return;
            }
            // Prune expired pending requests first
            List<PendingApproval> nextPending = new ArrayList<>(locked.pendingApprovals.size() + 1);
            boolean pruned = false;
            int existingIndex = -1;
            for (PendingApproval p : locked.pendingApprovals) {
                if (isExpired(p, pendingExpiryMillis, now)) {
                    pruned = true;
                    continue;
                }
                ApprovalKey pk = new ApprovalKey(p.getProvider(), p.getStoreContext(), p.getCredentialId(), p.getItemFullName());
                if (pk.equals(key)) {
                    existingIndex = nextPending.size();
                }
                nextPending.add(p);
            }
            if (existingIndex >= 0) {
                PendingApproval existing = nextPending.get(existingIndex);
                boolean hasNewBuild = buildUrl != null && !buildUrl.isBlank()
                        && !Objects.equals(existing.getBuildUrl(), buildUrl);
                boolean hasNewRequester = requester != null && !requester.isBlank()
                        && existing.getRequester() == null;
                if (hasNewBuild || hasNewRequester) {
                    nextPending.set(existingIndex, new PendingApproval(
                            provider,
                            storeContext,
                            credentialId,
                            itemFullName,
                            existing.getRequestedAt(),
                            hasNewRequester ? requester : existing.getRequester(),
                            hasNewBuild ? buildUrl : existing.getBuildUrl(),
                            hasNewBuild ? buildDisplayName : existing.getBuildDisplayName()));
                    updateSnapshot(locked.approvedItems, nextPending, true);
                } else if (pruned) {
                    updateSnapshot(locked.approvedItems, nextPending, true);
                }
                return;
            }
            int limit = maxPendingApprovals;
            while (nextPending.size() >= limit && !nextPending.isEmpty()) {
                int oldestIdx = findOldestIndex(nextPending);
                PendingApproval evicted = nextPending.remove(oldestIdx);
                LOGGER.log(Level.WARNING,
                        "Pending credential approval queue reached capacity ({0}); evicting oldest request for "
                                + "credential ''{1}'' on item ''{2}''",
                        new Object[]{limit, evicted.getCredentialId(), evicted.getItemFullName()});
            }
            nextPending.add(new PendingApproval(
                    provider, storeContext, credentialId, itemFullName, now, requester, buildUrl, buildDisplayName));
            updateSnapshot(locked.approvedItems, nextPending, true);
        }
    }

    private static int findOldestIndex(@NonNull List<PendingApproval> entries) {
        int oldestIdx = 0;
        long oldestTime = entries.get(0).getRequestedAt();
        for (int i = 1; i < entries.size(); i++) {
            long ts = entries.get(i).getRequestedAt();
            if (ts < oldestTime) {
                oldestTime = ts;
                oldestIdx = i;
            }
        }
        return oldestIdx;
    }

    synchronized boolean removeByCredentialKeys(@NonNull Set<RestrictionKey> keysToRemove) {
        if (keysToRemove.isEmpty() || (snapshot.approvedItems.isEmpty() && snapshot.pendingApprovals.isEmpty())) {
            return false;
        }
        boolean modified = false;
        List<RuntimeApproval> nextApproved = new ArrayList<>(snapshot.approvedItems.size());
        for (RuntimeApproval a : snapshot.approvedItems) {
            if (keysToRemove.contains(new RestrictionKey(a.getProvider(), a.getStoreContext(), a.getCredentialId()))) {
                modified = true;
            } else {
                nextApproved.add(a);
            }
        }
        List<PendingApproval> nextPending = new ArrayList<>(snapshot.pendingApprovals.size());
        for (PendingApproval p : snapshot.pendingApprovals) {
            if (keysToRemove.contains(new RestrictionKey(p.getProvider(), p.getStoreContext(), p.getCredentialId()))) {
                modified = true;
            } else {
                nextPending.add(p);
            }
        }
        if (modified) {
            updateSnapshot(nextApproved, nextPending, true);
        }
        return modified;
    }

    synchronized boolean migrateCredentialKey(@NonNull RestrictionKey source, @NonNull RestrictionKey destination) {
        if (source.equals(destination) || (snapshot.approvedItems.isEmpty() && snapshot.pendingApprovals.isEmpty())) {
            return false;
        }
        boolean modified = false;
        List<RuntimeApproval> nextApproved = new ArrayList<>(snapshot.approvedItems.size());
        for (RuntimeApproval a : snapshot.approvedItems) {
            if (source.equals(new RestrictionKey(a.getProvider(), a.getStoreContext(), a.getCredentialId()))) {
                modified = true;
                nextApproved.add(new RuntimeApproval(
                        destination.provider(), destination.storeContext(), destination.credentialId(),
                        a.getItemFullName(), a.getApprovedAt()));
            } else {
                nextApproved.add(a);
            }
        }
        List<PendingApproval> nextPending = new ArrayList<>(snapshot.pendingApprovals.size());
        for (PendingApproval p : snapshot.pendingApprovals) {
            if (source.equals(new RestrictionKey(p.getProvider(), p.getStoreContext(), p.getCredentialId()))) {
                modified = true;
                nextPending.add(new PendingApproval(
                        destination.provider(), destination.storeContext(), destination.credentialId(),
                        p.getItemFullName(), p.getRequestedAt(),
                        p.getRequester(), p.getBuildUrl(), p.getBuildDisplayName()));
            } else {
                nextPending.add(p);
            }
        }
        if (modified) {
            updateSnapshot(nextApproved, nextPending, true);
        }
        return modified;
    }

    synchronized Set<RestrictionKey> collectStoreKeys(@NonNull String provider, @NonNull String storeContext) {
        Set<RestrictionKey> keys = new HashSet<>();
        for (RuntimeApproval a : snapshot.approvedItems) {
            if (provider.equals(a.getProvider()) && storeContext.equals(a.getStoreContext())) {
                keys.add(new RestrictionKey(a.getProvider(), a.getStoreContext(), a.getCredentialId()));
            }
        }
        for (PendingApproval p : snapshot.pendingApprovals) {
            if (provider.equals(p.getProvider()) && storeContext.equals(p.getStoreContext())) {
                keys.add(new RestrictionKey(p.getProvider(), p.getStoreContext(), p.getCredentialId()));
            }
        }
        return keys;
    }

    synchronized boolean hasStoreContext(@NonNull String storeContext) {
        for (RuntimeApproval a : snapshot.approvedItems) {
            if (storeContext.equals(a.getStoreContext())) {
                return true;
            }
        }
        for (PendingApproval p : snapshot.pendingApprovals) {
            if (storeContext.equals(p.getStoreContext())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Synchronizes runtime approvals and pending requests when an item or folder is renamed or moved.
     *
     * <p>Same-parent renames update matching paths and descendants in place. Cross-folder moves
     * (where the parent folder changes) invalidate runtime approvals for the moved item so approvals
     * cannot be carried across folder security boundaries. Folder {@code storeContext} values are
     * updated whenever the owning folder is renamed or moved.
     */
    synchronized void onItemLocationChanged(@NonNull String oldPath, @NonNull String newPath) {
        if (snapshot.approvedItems.isEmpty() && snapshot.pendingApprovals.isEmpty()) {
            return;
        }
        boolean sameParent = parentOf(oldPath).equals(parentOf(newPath));
        boolean modified = false;

        List<RuntimeApproval> nextApproved = new ArrayList<>(snapshot.approvedItems.size());
        for (RuntimeApproval a : snapshot.approvedItems) {
            String path = a.getItemFullName();
            String storeCtx = a.getStoreContext();
            String nextStoreCtx = remapPath(storeCtx, oldPath, newPath);
            boolean storeChanged = !nextStoreCtx.equals(storeCtx);
            if (path.equals(oldPath)) {
                modified = true;
                if (sameParent) {
                    nextApproved.add(new RuntimeApproval(
                            a.getProvider(), nextStoreCtx, a.getCredentialId(), newPath, a.getApprovedAt()));
                }
            } else if (CredentialsApprovalConfiguration.isDescendant(oldPath, path)) {
                modified = true;
                if (sameParent) {
                    nextApproved.add(new RuntimeApproval(
                            a.getProvider(), nextStoreCtx, a.getCredentialId(),
                            newPath + path.substring(oldPath.length()), a.getApprovedAt()));
                }
            } else if (storeChanged) {
                modified = true;
                nextApproved.add(new RuntimeApproval(
                        a.getProvider(), nextStoreCtx, a.getCredentialId(), path, a.getApprovedAt()));
            } else {
                nextApproved.add(a);
            }
        }

        List<PendingApproval> nextPending = new ArrayList<>(snapshot.pendingApprovals.size());
        for (PendingApproval p : snapshot.pendingApprovals) {
            String path = p.getItemFullName();
            String storeCtx = p.getStoreContext();
            String nextStoreCtx = remapPath(storeCtx, oldPath, newPath);
            boolean storeChanged = !nextStoreCtx.equals(storeCtx);
            if (path.equals(oldPath)) {
                modified = true;
                if (sameParent) {
                    nextPending.add(new PendingApproval(
                            p.getProvider(), nextStoreCtx, p.getCredentialId(), newPath, p.getRequestedAt(),
                            p.getRequester(), p.getBuildUrl(), p.getBuildDisplayName()));
                }
            } else if (CredentialsApprovalConfiguration.isDescendant(oldPath, path)) {
                modified = true;
                if (sameParent) {
                    nextPending.add(new PendingApproval(
                            p.getProvider(), nextStoreCtx, p.getCredentialId(),
                            newPath + path.substring(oldPath.length()), p.getRequestedAt(),
                            p.getRequester(), p.getBuildUrl(), p.getBuildDisplayName()));
                }
            } else if (storeChanged) {
                modified = true;
                nextPending.add(new PendingApproval(
                        p.getProvider(), nextStoreCtx, p.getCredentialId(), path, p.getRequestedAt(),
                        p.getRequester(), p.getBuildUrl(), p.getBuildDisplayName()));
            } else {
                nextPending.add(p);
            }
        }

        if (modified) {
            LOGGER.log(Level.FINE, "Updated runtime credential approvals for item move {0} -> {1} (sameParent={2})",
                    new Object[]{oldPath, newPath, sameParent});
            updateSnapshot(nextApproved, nextPending, true);
        }
    }

    synchronized void onItemDeleted(@NonNull String deletedPath) {
        if (snapshot.approvedItems.isEmpty() && snapshot.pendingApprovals.isEmpty()) {
            return;
        }
        boolean modified = false;

        List<RuntimeApproval> nextApproved = new ArrayList<>(snapshot.approvedItems.size());
        for (RuntimeApproval a : snapshot.approvedItems) {
            if (CredentialsApprovalConfiguration.matchesPath(deletedPath, a.getItemFullName())
                    || (!a.getStoreContext().isEmpty()
                            && CredentialsApprovalConfiguration.matchesPath(deletedPath, a.getStoreContext()))) {
                modified = true;
            } else {
                nextApproved.add(a);
            }
        }

        List<PendingApproval> nextPending = new ArrayList<>(snapshot.pendingApprovals.size());
        for (PendingApproval p : snapshot.pendingApprovals) {
            if (CredentialsApprovalConfiguration.matchesPath(deletedPath, p.getItemFullName())
                    || (!p.getStoreContext().isEmpty()
                            && CredentialsApprovalConfiguration.matchesPath(deletedPath, p.getStoreContext()))) {
                modified = true;
            } else {
                nextPending.add(p);
            }
        }

        if (modified) {
            LOGGER.log(Level.FINE, "Removed runtime credential approvals for deleted item {0}", deletedPath);
            updateSnapshot(nextApproved, nextPending, true);
        }
    }

    private void removePendingInternal(@NonNull ApprovalKey key, boolean asSystem) {
        List<PendingApproval> nextPending = new ArrayList<>(snapshot.pendingApprovals.size());
        for (PendingApproval p : snapshot.pendingApprovals) {
            if (!key.equals(new ApprovalKey(p.getProvider(), p.getStoreContext(), p.getCredentialId(), p.getItemFullName()))) {
                nextPending.add(p);
            }
        }
        updateSnapshot(snapshot.approvedItems, nextPending, asSystem);
    }

    private static List<PendingApproval> prunePendingMatching(@NonNull List<PendingApproval> pending,
                                                              @NonNull String provider,
                                                              @NonNull String storeContext,
                                                              @NonNull String credentialId,
                                                              @NonNull String approvedPath) {
        if (pending.isEmpty()) {
            return pending;
        }
        List<PendingApproval> result = new ArrayList<>(pending.size());
        for (PendingApproval p : pending) {
            if (provider.equals(p.getProvider())
                    && storeContext.equals(p.getStoreContext())
                    && credentialId.equals(p.getCredentialId())
                    && CredentialsApprovalConfiguration.matchesPath(approvedPath, p.getItemFullName())) {
                continue;
            }
            result.add(p);
        }
        return result;
    }

    private void updateSnapshot(@CheckForNull List<RuntimeApproval> nextApproved,
                                @CheckForNull List<PendingApproval> nextPending,
                                boolean asSystem) {
        Snapshot next = Snapshot.of(nextApproved, nextPending, pendingExpiryMillis, System.currentTimeMillis());
        this.approvedItems = new ArrayList<>(next.approvedItems);
        this.pendingApprovals = new ArrayList<>(next.pendingApprovals);
        this.snapshot = next;
        persist(asSystem);
    }

    @SuppressWarnings("try")
    private void persist(boolean asSystem) {
        try {
            if (asSystem) {
                try (ACLContext ignored = ACL.as2(ACL.SYSTEM2)) {
                    save();
                }
            } else {
                save();
            }
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "Failed to save credentialsApproval.xml", e);
        }
    }

    @NonNull
    static String remapPath(@NonNull String path, @NonNull String oldPath, @NonNull String newPath) {
        if (path.isEmpty()) {
            return path;
        }
        if (path.equals(oldPath)) {
            return newPath;
        }
        if (CredentialsApprovalConfiguration.isDescendant(oldPath, path)) {
            return newPath + path.substring(oldPath.length());
        }
        return path;
    }

    @NonNull
    private static String parentOf(@NonNull String normalizedPath) {
        int lastSlash = normalizedPath.lastIndexOf('/');
        return lastSlash < 0 ? "" : normalizedPath.substring(0, lastSlash);
    }

    private static boolean isExpired(@NonNull PendingApproval p, long expiryMillis, long now) {
        return expiryMillis > 0 && p.getRequestedAt() > 0 && (now - p.getRequestedAt()) > expiryMillis;
    }

    private record ApprovalKey(@NonNull String provider, @NonNull String storeContext,
                               @NonNull String credentialId, @NonNull String itemFullName) {}

    static final class Snapshot {
        static final Snapshot EMPTY = new Snapshot(List.of(), List.of(), Map.of(), Set.of(), Set.of());

        final List<RuntimeApproval> approvedItems;
        final List<PendingApproval> pendingApprovals;
        final Map<RestrictionKey, List<String>> approvedIndex;
        final Set<ApprovalKey> approvedKeySet;
        final Set<ApprovalKey> pendingKeySet;

        private Snapshot(List<RuntimeApproval> approvedItems,
                         List<PendingApproval> pendingApprovals,
                         Map<RestrictionKey, List<String>> approvedIndex,
                         Set<ApprovalKey> approvedKeySet,
                         Set<ApprovalKey> pendingKeySet) {
            this.approvedItems = approvedItems;
            this.pendingApprovals = pendingApprovals;
            this.approvedIndex = approvedIndex;
            this.approvedKeySet = approvedKeySet;
            this.pendingKeySet = pendingKeySet;
        }

        boolean isApproved(@NonNull RestrictionKey key, @NonNull String targetFullName, boolean inheritParentApprovals) {
            List<String> paths = approvedIndex.get(key);
            if (paths == null) {
                return false;
            }
            return inheritParentApprovals
                    ? CredentialsApprovalConfiguration.matchesAnyPath(paths, targetFullName)
                    : paths.contains(targetFullName);
        }

        @CheckForNull
        String findMatchingPath(@NonNull RestrictionKey key, @NonNull String targetFullName, boolean inheritParentApprovals) {
            List<String> paths = approvedIndex.get(key);
            if (paths == null) {
                return null;
            }
            for (String path : paths) {
                if (inheritParentApprovals
                        ? CredentialsApprovalConfiguration.matchesPath(path, targetFullName)
                        : path.equals(targetFullName)) {
                    return path;
                }
            }
            return null;
        }

        static Snapshot of(@CheckForNull List<RuntimeApproval> rawApproved,
                           @CheckForNull List<PendingApproval> rawPending,
                           long expiryMillis,
                           long now) {
            if ((rawApproved == null || rawApproved.isEmpty())
                    && (rawPending == null || rawPending.isEmpty())) {
                return EMPTY;
            }
            List<RuntimeApproval> normApproved = new ArrayList<>();
            Set<ApprovalKey> approvedKeys = new HashSet<>();
            Map<RestrictionKey, LinkedHashSet<String>> byKey = new LinkedHashMap<>();

            if (rawApproved != null) {
                for (RuntimeApproval a : rawApproved) {
                    if (a == null) {
                        continue;
                    }
                    String normCredId = CredentialsApprovalConfiguration.normalizeCredentialId(a.getCredentialId());
                    String normItem = CredentialsApprovalConfiguration.normalizeItemFullName(a.getItemFullName());
                    if (normCredId == null || normItem == null) {
                        continue;
                    }
                    String normProvider = CredentialsApprovalConfiguration.normalizeProvider(a.getProvider());
                    String normStore = CredentialsApprovalConfiguration.normalizeStoreContext(a.getStoreContext());
                    ApprovalKey ak = new ApprovalKey(normProvider, normStore, normCredId, normItem);
                    if (approvedKeys.add(ak)) {
                        normApproved.add(new RuntimeApproval(normProvider, normStore, normCredId, normItem, a.getApprovedAt()));
                        byKey.computeIfAbsent(new RestrictionKey(normProvider, normStore, normCredId), k -> new LinkedHashSet<>())
                                .add(normItem);
                    }
                }
            }

            Map<RestrictionKey, List<String>> index = new HashMap<>(byKey.size() * 2);
            for (Map.Entry<RestrictionKey, LinkedHashSet<String>> entry : byKey.entrySet()) {
                index.put(entry.getKey(), List.copyOf(entry.getValue()));
            }

            List<PendingApproval> normPending = new ArrayList<>();
            Set<ApprovalKey> pendingKeys = new HashSet<>();
            if (rawPending != null) {
                List<PendingApproval> sortedPending = new ArrayList<>(rawPending);
                sortedPending.sort(Comparator.comparingLong(p -> p != null ? p.getRequestedAt() : 0L));
                for (PendingApproval p : sortedPending) {
                    if (p == null || isExpired(p, expiryMillis, now)) {
                        continue;
                    }
                    String normCredId = CredentialsApprovalConfiguration.normalizeCredentialId(p.getCredentialId());
                    String normItem = CredentialsApprovalConfiguration.normalizeItemFullName(p.getItemFullName());
                    if (normCredId == null || normItem == null) {
                        continue;
                    }
                    String normProvider = CredentialsApprovalConfiguration.normalizeProvider(p.getProvider());
                    String normStore = CredentialsApprovalConfiguration.normalizeStoreContext(p.getStoreContext());
                    List<String> alreadyApproved = index.get(new RestrictionKey(normProvider, normStore, normCredId));
                    if (alreadyApproved != null && CredentialsApprovalConfiguration.matchesAnyPath(alreadyApproved, normItem)) {
                        continue;
                    }
                    ApprovalKey pk = new ApprovalKey(normProvider, normStore, normCredId, normItem);
                    if (pendingKeys.add(pk)) {
                        normPending.add(new PendingApproval(
                                normProvider, normStore, normCredId, normItem, p.getRequestedAt(),
                                p.getRequester(), p.getBuildUrl(), p.getBuildDisplayName()));
                    }
                }
            }

            return new Snapshot(
                    Collections.unmodifiableList(normApproved),
                    Collections.unmodifiableList(normPending),
                    Collections.unmodifiableMap(index),
                    Collections.unmodifiableSet(approvedKeys),
                    Collections.unmodifiableSet(pendingKeys));
        }
    }
}
