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

import com.cloudbees.plugins.credentials.common.IdCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.Describable;
import hudson.model.Descriptor;
import hudson.model.Item;
import hudson.model.ItemGroup;
import hudson.model.listeners.ItemListener;
import hudson.security.ACL;
import hudson.security.ACLContext;
import hudson.util.HttpResponses;
import jakarta.servlet.http.HttpServletResponse;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import jenkins.model.GlobalConfiguration;
import jenkins.model.GlobalConfigurationCategory;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.jenkinsci.Symbol;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.HttpResponse;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.Stapler;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.interceptor.RequirePOST;

/**
 * Central, downgrade-safe configuration for restricting individual credentials to explicitly
 * approved {@link Item} / {@link ItemGroup} full names, and for managing pending first-use
 * approval requests.
 *
 * <p>Restrictions are keyed by {@code (provider, credentialId)} so credentials in different
 * stores (such as system vs. folder stores) never collide. Because restriction state is stored
 * outside {@code credentials.xml} without introducing new {@link CredentialsScope} enum values,
 * plugin downgrades preserve existing credential scopes intact.
 *
 * <p>Reads are lock-free against an immutable {@code volatile} {@link State} snapshot; all
 * mutations execute inside {@code synchronized} methods that atomically replace the snapshot and
 * persist it to disk.
 */
@Extension
@Symbol("credentialsApproval")
public class CredentialsApprovalConfiguration extends GlobalConfiguration {

    private static final Logger LOGGER = Logger.getLogger(CredentialsApprovalConfiguration.class.getName());

    /**
     * Default {@link CredentialsProvider} class name when none is specified.
     */
    public static final String DEFAULT_PROVIDER = SystemCredentialsProvider.ProviderImpl.class.getName();

    private static final int MAX_PENDING_APPROVALS = 1000;

    /**
     * Persisted list of restricted credentials and their approved items.
     */
    private List<CredentialRestriction> restrictions;

    /**
     * Persisted list of pending first-use approval requests.
     */
    private List<PendingApproval> pendingApprovals;

    /**
     * Immutable snapshot rebuilt atomically on every mutation and load.
     */
    private transient volatile State state = State.EMPTY;

    /**
     * Default constructor loading persisted configuration from disk.
     */
    public CredentialsApprovalConfiguration() {
        load();
    }

    /**
     * Returns the singleton {@link CredentialsApprovalConfiguration} instance, or {@code null}
     * if Jenkins is not running or the extension is not registered.
     *
     * @return the singleton instance or {@code null}.
     */
    @CheckForNull
    public static CredentialsApprovalConfiguration get() {
        if (Jenkins.getInstanceOrNull() == null) {
            return null;
        }
        return GlobalConfiguration.all().get(CredentialsApprovalConfiguration.class);
    }

    /**
     * {@inheritDoc}
     */
    @NonNull
    @Override
    public GlobalConfigurationCategory getCategory() {
        return GlobalConfigurationCategory.get(GlobalCredentialsConfiguration.Category.class);
    }

    /**
     * {@inheritDoc}
     */
    @NonNull
    @Override
    public String getDisplayName() {
        return Messages.CredentialsApprovalConfiguration_DisplayName();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public synchronized void load() {
        this.restrictions = null;
        this.pendingApprovals = null;
        super.load();
        State loaded = State.of(this.restrictions, this.pendingApprovals);
        this.restrictions = new ArrayList<>(loaded.restrictions);
        this.pendingApprovals = new ArrayList<>(loaded.pendingApprovals);
        this.state = loaded;
    }

    /**
     * Returns an unmodifiable snapshot of all configured credential restrictions.
     *
     * @return immutable list of {@link CredentialRestriction}s.
     */
    @NonNull
    public List<CredentialRestriction> getRestrictions() {
        return state.restrictions;
    }

    /**
     * Replaces all configured credential restrictions and persists the configuration.
     * Any pending approval requests that are now satisfied (or whose credential is no longer
     * restricted) are automatically pruned.
     *
     * @param restrictions the new list of restrictions (may be {@code null} to clear).
     */
    public void setRestrictions(@CheckForNull List<CredentialRestriction> restrictions) {
        synchronized (this) {
            updateState(restrictions, state.pendingApprovals, false);
        }
    }

    /**
     * Returns an unmodifiable snapshot of all pending first-use approval requests.
     *
     * @return immutable list of {@link PendingApproval}s.
     */
    @NonNull
    public List<PendingApproval> getPendingApprovals() {
        return state.pendingApprovals;
    }

    /**
     * Marks a credential in the default ({@link SystemCredentialsProvider.ProviderImpl}) store as
     * restricted without approving any items yet.
     *
     * @param credentialId the credential ID.
     */
    public synchronized void restrict(@NonNull String credentialId) {
        restrict(DEFAULT_PROVIDER, credentialId);
    }

    /**
     * Marks a credential in the specified provider store as restricted without approving any items yet.
     * If the credential is already restricted, existing approved items are preserved.
     *
     * @param provider     the {@link CredentialsProvider} class name (blank defaults to {@link #DEFAULT_PROVIDER}).
     * @param credentialId the credential ID (must not be blank).
     */
    public synchronized void restrict(@CheckForNull String provider, @NonNull String credentialId) {
        String normProvider = normalizeProvider(provider);
        String normCredId = requireCredentialId(credentialId);
        RestrictionKey key = new RestrictionKey(normProvider, normCredId);
        if (state.restrictionIndex.containsKey(key)) {
            return;
        }
        List<CredentialRestriction> next = new ArrayList<>(state.restrictions);
        next.add(new CredentialRestriction(normProvider, normCredId, List.of()));
        updateState(next, state.pendingApprovals, false);
    }

    /**
     * Removes the restriction (and any pending approval requests) for a credential in the default store.
     *
     * @param credentialId the credential ID.
     * @return {@code true} if a restriction was removed.
     */
    public synchronized boolean unrestrict(@NonNull String credentialId) {
        return unrestrict(DEFAULT_PROVIDER, credentialId);
    }

    /**
     * Removes the restriction (and any pending approval requests) for a credential in the specified store.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @return {@code true} if a restriction was removed.
     */
    public synchronized boolean unrestrict(@CheckForNull String provider, @NonNull String credentialId) {
        String normProvider = normalizeProvider(provider);
        String normCredId = normalizeCredentialId(credentialId);
        if (normCredId == null) {
            return false;
        }
        RestrictionKey key = new RestrictionKey(normProvider, normCredId);
        if (!state.restrictionIndex.containsKey(key)) {
            return false;
        }
        List<CredentialRestriction> next = new ArrayList<>(state.restrictions.size());
        for (CredentialRestriction r : state.restrictions) {
            if (!key.equals(new RestrictionKey(r.getProvider(), r.getCredentialId()))) {
                next.add(r);
            }
        }
        updateState(next, state.pendingApprovals, false);
        return true;
    }

    /**
     * Approves an item or folder full name to use the specified restricted credential in the default store.
     * If the credential is not yet marked restricted, it is marked restricted with this item approved.
     *
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the approval was newly added.
     */
    public synchronized boolean approve(@NonNull String credentialId, @NonNull String itemFullName) {
        return approve(DEFAULT_PROVIDER, credentialId, itemFullName);
    }

    /**
     * Approves an item or folder full name to use the specified restricted credential in the given store.
     * If the credential is not yet marked restricted, it is marked restricted with this item approved.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the approval was newly added.
     */
    public synchronized boolean approve(@CheckForNull String provider, @NonNull String credentialId,
                                        @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normCredId = requireCredentialId(credentialId);
        String normItem = requireItemFullName(itemFullName);
        RestrictionKey key = new RestrictionKey(normProvider, normCredId);

        List<CredentialRestriction> next = new ArrayList<>(state.restrictions.size() + 1);
        boolean found = false;
        boolean added = false;
        for (CredentialRestriction r : state.restrictions) {
            if (key.equals(new RestrictionKey(r.getProvider(), r.getCredentialId()))) {
                found = true;
                List<ApprovedItem> items = new ArrayList<>(r.getApprovedItems());
                ApprovedItem candidate = new ApprovedItem(normItem);
                if (!items.contains(candidate)) {
                    items.add(candidate);
                    added = true;
                }
                next.add(new CredentialRestriction(normProvider, normCredId, items));
            } else {
                next.add(r);
            }
        }
        if (!found) {
            next.add(new CredentialRestriction(normProvider, normCredId, List.of(new ApprovedItem(normItem))));
            added = true;
        }
        if (added) {
            updateState(next, state.pendingApprovals, false);
        }
        return added;
    }

    /**
     * Revokes an item or folder approval from a restricted credential in the default store.
     * The credential remains restricted (even if no approved items remain).
     *
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the approval was removed.
     */
    public synchronized boolean revoke(@NonNull String credentialId, @NonNull String itemFullName) {
        return revoke(DEFAULT_PROVIDER, credentialId, itemFullName);
    }

    /**
     * Revokes an item or folder approval from a restricted credential in the specified store.
     * The credential remains restricted (even if no approved items remain).
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the approval was removed.
     */
    public synchronized boolean revoke(@CheckForNull String provider, @NonNull String credentialId,
                                       @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        RestrictionKey key = new RestrictionKey(normProvider, normCredId);
        if (!state.restrictionIndex.containsKey(key)) {
            return false;
        }
        List<CredentialRestriction> next = new ArrayList<>(state.restrictions.size());
        boolean removed = false;
        for (CredentialRestriction r : state.restrictions) {
            if (key.equals(new RestrictionKey(r.getProvider(), r.getCredentialId()))) {
                List<ApprovedItem> remaining = new ArrayList<>(r.getApprovedItems().size());
                for (ApprovedItem item : r.getApprovedItems()) {
                    if (normItem.equals(item.getFullName())) {
                        removed = true;
                    } else {
                        remaining.add(item);
                    }
                }
                next.add(new CredentialRestriction(normProvider, normCredId, remaining));
            } else {
                next.add(r);
            }
        }
        if (removed) {
            updateState(next, state.pendingApprovals, false);
        }
        return removed;
    }

    /**
     * Approves a pending first-use request, atomically adding the item to the credential's approved
     * list and removing the pending entry.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if a matching pending request was approved.
     */
    public synchronized boolean approvePending(@CheckForNull String provider, @NonNull String credentialId,
                                               @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        PendingKey pendingKey = new PendingKey(normProvider, normCredId, normItem);
        if (!state.pendingIndex.contains(pendingKey)) {
            return false;
        }
        approve(normProvider, normCredId, normItem);
        return true;
    }

    /**
     * Rejects and removes a pending first-use approval request without granting access.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if a matching pending request was removed.
     */
    public synchronized boolean rejectPending(@CheckForNull String provider, @NonNull String credentialId,
                                              @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        PendingKey pendingKey = new PendingKey(normProvider, normCredId, normItem);
        if (!state.pendingIndex.contains(pendingKey)) {
            return false;
        }
        List<PendingApproval> nextPending = new ArrayList<>(state.pendingApprovals.size());
        for (PendingApproval p : state.pendingApprovals) {
            if (!pendingKey.equals(new PendingKey(p.getProvider(), p.getCredentialId(), p.getItemFullName()))) {
                nextPending.add(p);
            }
        }
        updateState(state.restrictions, nextPending, false);
        return true;
    }

    /**
     * Returns {@code true} if the specified credential in the given store is currently restricted.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @return {@code true} if restricted.
     */
    public boolean isRestricted(@CheckForNull String provider, @CheckForNull String credentialId) {
        String normCredId = normalizeCredentialId(credentialId);
        if (normCredId == null) {
            return false;
        }
        return state.restrictionIndex.containsKey(new RestrictionKey(normalizeProvider(provider), normCredId));
    }

    /**
     * Checks whether the specified item or folder full name is approved to use the credential in
     * the given store. Returns {@code true} if the credential is not restricted or if the item
     * (or an ancestor folder separated by an exact {@code '/'} boundary) is approved.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the target item or folder full name.
     * @return {@code true} if allowed, {@code false} if blocked.
     */
    public boolean isApproved(@CheckForNull String provider, @CheckForNull String credentialId,
                              @CheckForNull String itemFullName) {
        State snapshot = this.state;
        if (!snapshot.hasRestrictions()) {
            return true;
        }
        String normCredId = normalizeCredentialId(credentialId);
        if (normCredId == null) {
            return false;
        }
        List<String> approvedPaths = snapshot.restrictionIndex.get(
                new RestrictionKey(normalizeProvider(provider), normCredId));
        if (approvedPaths == null) {
            return true;
        }
        String normTarget = normalizeItemFullName(itemFullName);
        if (normTarget == null) {
            return false;
        }
        return matchesAnyPath(approvedPaths, normTarget);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public synchronized boolean configure(StaplerRequest2 req, JSONObject json) throws FormException {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        List<CredentialRestriction> bound = req.bindJSONToList(CredentialRestriction.class, json.get("restrictions"));
        updateState(bound, state.pendingApprovals, false);
        return true;
    }

    /**
     * Stapler endpoint wired to the Pending Approvals table to approve a pending first-use request.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return HTTP 200 on success or 400 on invalid input.
     */
    @RequirePOST
    @Restricted(NoExternalUse.class)
    public HttpResponse doApprovePending(@QueryParameter String provider,
                                         @QueryParameter String credentialId,
                                         @QueryParameter String itemFullName) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_BAD_REQUEST,
                    "credentialId and itemFullName must be non-empty");
        }
        approvePending(provider, normCredId, normItem);
        return HttpResponses.ok();
    }

    /**
     * Stapler endpoint wired to the Pending Approvals table to reject a pending first-use request.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return HTTP 200 on success or 400 on invalid input.
     */
    @RequirePOST
    @Restricted(NoExternalUse.class)
    public HttpResponse doRejectPending(@QueryParameter String provider,
                                        @QueryParameter String credentialId,
                                        @QueryParameter String itemFullName) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_BAD_REQUEST,
                    "credentialId and itemFullName must be non-empty");
        }
        rejectPending(provider, normCredId, normItem);
        return HttpResponses.ok();
    }

    private void recordPendingApprovalIfAbsent(@NonNull String provider, @NonNull String credentialId,
                                               @NonNull String itemFullName) {
        PendingKey key = new PendingKey(provider, credentialId, itemFullName);
        State current = this.state;
        if (current.pendingIndex.contains(key) || current.pendingApprovals.size() >= MAX_PENDING_APPROVALS) {
            return;
        }
        synchronized (this) {
            State locked = this.state;
            if (locked.pendingIndex.contains(key) || locked.pendingApprovals.size() >= MAX_PENDING_APPROVALS) {
                return;
            }
            RestrictionKey restrictionKey = new RestrictionKey(provider, credentialId);
            List<String> approvedPaths = locked.restrictionIndex.get(restrictionKey);
            if (approvedPaths == null || matchesAnyPath(approvedPaths, itemFullName)) {
                return;
            }
            List<PendingApproval> nextPending = new ArrayList<>(locked.pendingApprovals.size() + 1);
            nextPending.addAll(locked.pendingApprovals);
            nextPending.add(new PendingApproval(provider, credentialId, itemFullName, System.currentTimeMillis()));
            updateState(locked.restrictions, nextPending, true);
        }
    }

    /**
     * Removes any restriction and pending approval requests for a deleted credential so a future
     * credential reusing the same ID cannot inherit stale approvals.
     */
    static void onCredentialRemoved(@CheckForNull String providerClassName, @CheckForNull Credentials credentials) {
        if (!(credentials instanceof IdCredentials idCredentials)) {
            return;
        }
        onCredentialsRemoved(providerClassName, List.of(idCredentials));
    }

    /**
     * Removes restrictions and pending approval requests for all credentials in a deleted domain.
     */
    static void onCredentialsRemoved(@CheckForNull String providerClassName,
                                     @CheckForNull Collection<? extends Credentials> removedCredentials) {
        if (removedCredentials == null || removedCredentials.isEmpty()) {
            return;
        }
        CredentialsApprovalConfiguration config = get();
        if (config == null || !config.state.hasRestrictions()) {
            return;
        }
        String normProvider = normalizeProvider(providerClassName);
        Set<RestrictionKey> keysToRemove = new HashSet<>();
        for (Credentials c : removedCredentials) {
            if (c instanceof IdCredentials idCredentials) {
                String normId = normalizeCredentialId(idCredentials.getId());
                if (normId != null) {
                    keysToRemove.add(new RestrictionKey(normProvider, normId));
                }
            }
        }
        if (keysToRemove.isEmpty()) {
            return;
        }
        config.removeRestrictionsByKeys(keysToRemove);
    }

    private synchronized void removeRestrictionsByKeys(@NonNull Set<RestrictionKey> keysToRemove) {
        boolean changed = false;
        List<CredentialRestriction> nextRestrictions = new ArrayList<>(state.restrictions.size());
        for (CredentialRestriction r : state.restrictions) {
            if (keysToRemove.contains(new RestrictionKey(r.getProvider(), r.getCredentialId()))) {
                changed = true;
            } else {
                nextRestrictions.add(r);
            }
        }
        if (changed) {
            LOGGER.log(Level.FINE, "Cleaned up credential restrictions for removed credentials: {0}", keysToRemove);
            updateState(nextRestrictions, state.pendingApprovals, true);
        }
    }

    synchronized void onItemLocationChanged(@CheckForNull String oldFullName, @CheckForNull String newFullName) {
        String oldPath = normalizeItemFullName(oldFullName);
        String newPath = normalizeItemFullName(newFullName);
        if (oldPath == null || newPath == null || oldPath.equals(newPath) || !state.hasRestrictions()) {
            return;
        }
        boolean modified = false;
        List<CredentialRestriction> nextRestrictions = new ArrayList<>(state.restrictions.size());
        for (CredentialRestriction r : state.restrictions) {
            List<ApprovedItem> updatedItems = new ArrayList<>(r.getApprovedItems().size());
            for (ApprovedItem item : r.getApprovedItems()) {
                String path = item.getFullName();
                if (path.equals(oldPath)) {
                    updatedItems.add(new ApprovedItem(newPath));
                    modified = true;
                } else if (isDescendant(oldPath, path)) {
                    updatedItems.add(new ApprovedItem(newPath + path.substring(oldPath.length())));
                    modified = true;
                } else {
                    updatedItems.add(item);
                }
            }
            nextRestrictions.add(new CredentialRestriction(r.getProvider(), r.getCredentialId(), updatedItems));
        }

        List<PendingApproval> nextPending = new ArrayList<>(state.pendingApprovals.size());
        for (PendingApproval p : state.pendingApprovals) {
            String path = p.getItemFullName();
            if (path.equals(oldPath)) {
                nextPending.add(new PendingApproval(p.getProvider(), p.getCredentialId(), newPath, p.getRequestedAt()));
                modified = true;
            } else if (isDescendant(oldPath, path)) {
                nextPending.add(new PendingApproval(
                        p.getProvider(), p.getCredentialId(), newPath + path.substring(oldPath.length()), p.getRequestedAt()));
                modified = true;
            } else {
                nextPending.add(p);
            }
        }

        if (modified) {
            LOGGER.log(Level.FINE, "Updated credential approvals for moved item {0} -> {1}",
                    new Object[]{oldPath, newPath});
            updateState(nextRestrictions, nextPending, true);
        }
    }

    synchronized void onItemDeleted(@CheckForNull String itemFullName) {
        String deletedPath = normalizeItemFullName(itemFullName);
        if (deletedPath == null || !state.hasRestrictions()) {
            return;
        }
        boolean modified = false;
        List<CredentialRestriction> nextRestrictions = new ArrayList<>(state.restrictions.size());
        for (CredentialRestriction r : state.restrictions) {
            List<ApprovedItem> remaining = new ArrayList<>(r.getApprovedItems().size());
            for (ApprovedItem item : r.getApprovedItems()) {
                if (matchesPath(deletedPath, item.getFullName())) {
                    modified = true;
                } else {
                    remaining.add(item);
                }
            }
            nextRestrictions.add(new CredentialRestriction(r.getProvider(), r.getCredentialId(), remaining));
        }

        List<PendingApproval> nextPending = new ArrayList<>(state.pendingApprovals.size());
        for (PendingApproval p : state.pendingApprovals) {
            if (matchesPath(deletedPath, p.getItemFullName())) {
                modified = true;
            } else {
                nextPending.add(p);
            }
        }

        if (modified) {
            LOGGER.log(Level.FINE, "Removed credential approvals for deleted item {0}", deletedPath);
            updateState(nextRestrictions, nextPending, true);
        }
    }

    private void updateState(@CheckForNull List<CredentialRestriction> nextRestrictions,
                             @CheckForNull List<PendingApproval> nextPending,
                             boolean asSystem) {
        State next = State.of(nextRestrictions, nextPending);
        this.restrictions = new ArrayList<>(next.restrictions);
        this.pendingApprovals = new ArrayList<>(next.pendingApprovals);
        this.state = next;
        if (asSystem) {
            try (ACLContext ignored = ACL.as2(ACL.SYSTEM2)) {
                save();
            }
        } else {
            save();
        }
    }

    static boolean matchesPath(@NonNull String basePath, @NonNull String targetPath) {
        return targetPath.equals(basePath) || isDescendant(basePath, targetPath);
    }

    private static boolean matchesAnyPath(@NonNull List<String> approvedPaths, @NonNull String targetPath) {
        for (String approvedPath : approvedPaths) {
            if (matchesPath(approvedPath, targetPath)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isDescendant(@NonNull String basePath, @NonNull String targetPath) {
        return targetPath.length() > basePath.length()
                && targetPath.startsWith(basePath)
                && targetPath.charAt(basePath.length()) == '/';
    }

    @NonNull
    private static String normalizeProvider(@CheckForNull String provider) {
        if (provider == null) {
            return DEFAULT_PROVIDER;
        }
        String trimmed = provider.trim();
        return trimmed.isEmpty() ? DEFAULT_PROVIDER : trimmed;
    }

    @CheckForNull
    private static String normalizeCredentialId(@CheckForNull String credentialId) {
        if (credentialId == null) {
            return null;
        }
        String trimmed = credentialId.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    @NonNull
    private static String requireCredentialId(@NonNull String credentialId) {
        String normalized = normalizeCredentialId(credentialId);
        if (normalized == null) {
            throw new IllegalArgumentException("Credential ID must not be blank");
        }
        return normalized;
    }

    @CheckForNull
    private static String normalizeItemFullName(@CheckForNull String itemFullName) {
        if (itemFullName == null) {
            return null;
        }
        String trimmed = itemFullName.trim();
        while (trimmed.startsWith("/")) {
            trimmed = trimmed.substring(1).trim();
        }
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1).trim();
        }
        return trimmed.isEmpty() ? null : trimmed;
    }

    @NonNull
    private static String requireItemFullName(@NonNull String itemFullName) {
        String normalized = normalizeItemFullName(itemFullName);
        if (normalized == null) {
            throw new IllegalArgumentException("Item full name must not be blank");
        }
        return normalized;
    }

    /**
     * Per-lookup evaluation context that resolves {@link CredentialsApprovalConfiguration} and
     * computes the target item full name at most once per lookup call.
     */
    static final class LookupContext {

        static final LookupContext NO_RESTRICTIONS = new LookupContext(null, State.EMPTY, null);

        @CheckForNull
        private final CredentialsApprovalConfiguration config;
        @NonNull
        private final State state;
        @CheckForNull
        private final String itemFullName;

        private LookupContext(@CheckForNull CredentialsApprovalConfiguration config,
                              @NonNull State state,
                              @CheckForNull String itemFullName) {
            this.config = config;
            this.state = state;
            this.itemFullName = itemFullName;
        }

        @NonNull
        static LookupContext forContext(@CheckForNull Object context) {
            CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
            if (config == null) {
                return NO_RESTRICTIONS;
            }
            State snapshot = config.state;
            if (!snapshot.hasRestrictions()) {
                return NO_RESTRICTIONS;
            }
            Item targetItem = resolveEffectiveItem(context);
            String fullName = targetItem != null ? normalizeItemFullName(targetItem.getFullName()) : null;
            return new LookupContext(config, snapshot, fullName);
        }

        @CheckForNull
        private static Item resolveEffectiveItem(@CheckForNull Object context) {
            if (context instanceof Item item) {
                return item;
            }
            if (context instanceof ItemGroup<?> group) {
                // Support plugins calling lookupCredentialsInItemGroup(type, job.getParent(), ...)
                // during a Stapler request targeting a direct child Item of that group.
                StaplerRequest2 req = Stapler.getCurrentRequest2();
                if (req != null) {
                    Item ancestor = req.findAncestorObject(Item.class);
                    if (ancestor != null && ancestor.getParent() == group) {
                        return ancestor;
                    }
                }
            }
            return null;
        }

        boolean hasRestrictions() {
            return state.hasRestrictions();
        }

        boolean isAllowed(@NonNull CredentialsProvider provider, @NonNull Credentials credentials,
                          boolean recordPending) {
            return isAllowed(provider.getClass().getName(), credentials, recordPending);
        }

        boolean isAllowed(@NonNull String providerClassName, @NonNull Credentials credentials,
                          boolean recordPending) {
            if (!state.hasRestrictions()) {
                return true;
            }
            if (!(credentials instanceof IdCredentials idCredentials)) {
                return true;
            }
            String normCredId = normalizeCredentialId(idCredentials.getId());
            if (normCredId == null) {
                return true;
            }
            List<String> approvedPaths = state.restrictionIndex.get(
                    new RestrictionKey(providerClassName, normCredId));
            if (approvedPaths == null) {
                return true;
            }
            if (itemFullName == null) {
                return false;
            }
            if (matchesAnyPath(approvedPaths, itemFullName)) {
                return true;
            }
            if (recordPending && config != null) {
                config.recordPendingApprovalIfAbsent(providerClassName, normCredId, itemFullName);
            }
            return false;
        }
    }

    private record RestrictionKey(@NonNull String provider, @NonNull String credentialId) {}

    private record PendingKey(@NonNull String provider, @NonNull String credentialId, @NonNull String itemFullName) {}

    private static final class State {
        static final State EMPTY = new State(List.of(), List.of(), Map.of(), Set.of());

        final List<CredentialRestriction> restrictions;
        final List<PendingApproval> pendingApprovals;
        final Map<RestrictionKey, List<String>> restrictionIndex;
        final Set<PendingKey> pendingIndex;

        private State(List<CredentialRestriction> restrictions,
                      List<PendingApproval> pendingApprovals,
                      Map<RestrictionKey, List<String>> restrictionIndex,
                      Set<PendingKey> pendingIndex) {
            this.restrictions = restrictions;
            this.pendingApprovals = pendingApprovals;
            this.restrictionIndex = restrictionIndex;
            this.pendingIndex = pendingIndex;
        }

        boolean hasRestrictions() {
            return !restrictionIndex.isEmpty();
        }

        static State of(@CheckForNull List<CredentialRestriction> rawRestrictions,
                        @CheckForNull List<PendingApproval> rawPending) {
            if ((rawRestrictions == null || rawRestrictions.isEmpty())
                    && (rawPending == null || rawPending.isEmpty())) {
                return EMPTY;
            }
            Map<RestrictionKey, LinkedHashSet<String>> merged = new LinkedHashMap<>();
            if (rawRestrictions != null) {
                for (CredentialRestriction r : rawRestrictions) {
                    if (r == null) {
                        continue;
                    }
                    String normCredId = normalizeCredentialId(r.getCredentialId());
                    if (normCredId == null) {
                        continue;
                    }
                    String normProvider = normalizeProvider(r.getProvider());
                    RestrictionKey key = new RestrictionKey(normProvider, normCredId);
                    LinkedHashSet<String> items = merged.computeIfAbsent(key, k -> new LinkedHashSet<>());
                    for (ApprovedItem item : r.getApprovedItems()) {
                        if (item != null) {
                            String normItem = normalizeItemFullName(item.getFullName());
                            if (normItem != null) {
                                items.add(normItem);
                            }
                        }
                    }
                }
            }

            List<CredentialRestriction> normRestrictions = new ArrayList<>(merged.size());
            Map<RestrictionKey, List<String>> index = new HashMap<>(merged.size() * 2);
            for (Map.Entry<RestrictionKey, LinkedHashSet<String>> entry : merged.entrySet()) {
                RestrictionKey key = entry.getKey();
                List<String> paths = List.copyOf(entry.getValue());
                List<ApprovedItem> approvedItems = paths.stream().map(ApprovedItem::new).toList();
                normRestrictions.add(new CredentialRestriction(key.provider(), key.credentialId(), approvedItems));
                index.put(key, paths);
            }

            List<PendingApproval> normPending = new ArrayList<>();
            Set<PendingKey> pendingSet = new HashSet<>();
            if (rawPending != null && !index.isEmpty()) {
                for (PendingApproval p : rawPending) {
                    if (p == null) {
                        continue;
                    }
                    String normCredId = normalizeCredentialId(p.getCredentialId());
                    String normItem = normalizeItemFullName(p.getItemFullName());
                    if (normCredId == null || normItem == null) {
                        continue;
                    }
                    String normProvider = normalizeProvider(p.getProvider());
                    List<String> approvedPaths = index.get(new RestrictionKey(normProvider, normCredId));
                    // Prune pending entries for unrestricted credentials or already-approved items
                    if (approvedPaths == null || matchesAnyPath(approvedPaths, normItem)) {
                        continue;
                    }
                    PendingKey pk = new PendingKey(normProvider, normCredId, normItem);
                    if (pendingSet.add(pk)) {
                        normPending.add(new PendingApproval(normProvider, normCredId, normItem, p.getRequestedAt()));
                    }
                }
            }

            return new State(
                    Collections.unmodifiableList(normRestrictions),
                    Collections.unmodifiableList(normPending),
                    Collections.unmodifiableMap(index),
                    Collections.unmodifiableSet(pendingSet));
        }
    }

    /**
     * A restricted credential entry bound to a specific {@link CredentialsProvider} store and its
     * list of approved items/folders.
     */
    public static final class CredentialRestriction implements Describable<CredentialRestriction> {

        private final String credentialId;
        private String provider = DEFAULT_PROVIDER;
        private List<ApprovedItem> approvedItems = List.of();

        @DataBoundConstructor
        public CredentialRestriction(@NonNull String credentialId) {
            this.credentialId = credentialId != null ? credentialId.trim() : "";
        }

        public CredentialRestriction(@CheckForNull String provider, @NonNull String credentialId,
                                     @CheckForNull List<ApprovedItem> approvedItems) {
            this(credentialId);
            setProvider(provider);
            setApprovedItems(approvedItems);
        }

        @NonNull
        public String getCredentialId() {
            return credentialId != null ? credentialId : "";
        }

        @NonNull
        public String getProvider() {
            return normalizeProvider(provider);
        }

        @DataBoundSetter
        public void setProvider(@CheckForNull String provider) {
            this.provider = normalizeProvider(provider);
        }

        @NonNull
        public List<ApprovedItem> getApprovedItems() {
            return approvedItems != null ? approvedItems : List.of();
        }

        @DataBoundSetter
        public void setApprovedItems(@CheckForNull List<ApprovedItem> approvedItems) {
            if (approvedItems == null || approvedItems.isEmpty()) {
                this.approvedItems = List.of();
            } else {
                List<ApprovedItem> copy = new ArrayList<>(approvedItems.size());
                for (ApprovedItem item : approvedItems) {
                    if (item != null && !item.getFullName().isEmpty()) {
                        copy.add(item);
                    }
                }
                this.approvedItems = Collections.unmodifiableList(copy);
            }
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof CredentialRestriction that)) {
                return false;
            }
            return Objects.equals(getProvider(), that.getProvider())
                    && Objects.equals(getCredentialId(), that.getCredentialId())
                    && Objects.equals(getApprovedItems(), that.getApprovedItems());
        }

        @Override
        public int hashCode() {
            return Objects.hash(getProvider(), getCredentialId(), getApprovedItems());
        }

        @Extension
        @Symbol("credentialRestriction")
        public static class DescriptorImpl extends Descriptor<CredentialRestriction> {

            @NonNull
            @Override
            public String getDisplayName() {
                return "Credential Restriction";
            }

            @NonNull
            public String getDefaultProvider() {
                return DEFAULT_PROVIDER;
            }
        }
    }

    /**
     * An approved item or folder full name entry for a {@link CredentialRestriction}.
     */
    public static final class ApprovedItem implements Describable<ApprovedItem> {

        private final String fullName;

        @DataBoundConstructor
        public ApprovedItem(@NonNull String fullName) {
            String normalized = normalizeItemFullName(fullName);
            this.fullName = normalized != null ? normalized : "";
        }

        @NonNull
        public String getFullName() {
            return fullName != null ? fullName : "";
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof ApprovedItem that)) {
                return false;
            }
            return Objects.equals(getFullName(), that.getFullName());
        }

        @Override
        public int hashCode() {
            return Objects.hash(getFullName());
        }

        @Extension
        @Symbol("approvedItem")
        public static class DescriptorImpl extends Descriptor<ApprovedItem> {

            @NonNull
            @Override
            public String getDisplayName() {
                return "Approved Item";
            }
        }
    }

    /**
     * A pending first-use approval request recorded when an unapproved item attempts to access a
     * restricted credential.
     */
    public static final class PendingApproval {

        private final String provider;
        private final String credentialId;
        private final String itemFullName;
        private final long requestedAt;

        public PendingApproval(@NonNull String provider, @NonNull String credentialId,
                               @NonNull String itemFullName, long requestedAt) {
            this.provider = normalizeProvider(provider);
            this.credentialId = credentialId;
            this.itemFullName = itemFullName;
            this.requestedAt = requestedAt;
        }

        @NonNull
        public String getProvider() {
            return normalizeProvider(provider);
        }

        @NonNull
        public String getCredentialId() {
            return credentialId;
        }

        @NonNull
        public String getItemFullName() {
            return itemFullName;
        }

        public long getRequestedAt() {
            return requestedAt;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof PendingApproval that)) {
                return false;
            }
            return Objects.equals(getProvider(), that.getProvider())
                    && Objects.equals(credentialId, that.credentialId)
                    && Objects.equals(itemFullName, that.itemFullName);
        }

        @Override
        public int hashCode() {
            return Objects.hash(getProvider(), credentialId, itemFullName);
        }
    }

    /**
     * Synchronizes credential approvals and pending requests when Jenkins items are renamed,
     * moved, or deleted.
     */
    @Extension
    @Restricted(NoExternalUse.class)
    public static class ItemLifecycleListener extends ItemListener {

        @Override
        public void onLocationChanged(Item item, String oldFullName, String newFullName) {
            CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
            if (config != null) {
                config.onItemLocationChanged(oldFullName, newFullName);
            }
        }

        @Override
        public void onDeleted(Item item) {
            CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
            if (config != null && item != null) {
                config.onItemDeleted(item.getFullName());
            }
        }
    }
}
