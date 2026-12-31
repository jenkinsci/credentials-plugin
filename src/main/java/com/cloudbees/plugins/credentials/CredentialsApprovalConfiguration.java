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
 * <p>Storage is split into two independent persistence layers:
 * <ul>
 *   <li><strong>Declarative / JCasC-managed configuration</strong> (this {@link GlobalConfiguration}):
 *       declares which {@code (provider, credentialId)} credentials are restricted and any
 *       pre-approved items/folders. Reloading JCasC or saving the System Configuration page only
 *       updates this file.</li>
 *   <li><strong>Runtime approvals state</strong> ({@code $JENKINS_HOME/credentialsApproval.xml} via
 *       {@link CredentialsApprovalState}): stores approvals granted at runtime and pending
 *       first-use approval requests. JCasC reloads, stale System Configuration form submits, and
 *       job {@code config.xml} saves never overwrite this file.</li>
 * </ul>
 *
 * <p>At lookup time, an item is permitted if it matches the union of declarative pre-approvals and
 * runtime approvals. All reads are lock-free against immutable {@code volatile} snapshots.
 */
@Extension
@Symbol("credentialsApproval")
public class CredentialsApprovalConfiguration extends GlobalConfiguration {

    private static final Logger LOGGER = Logger.getLogger(CredentialsApprovalConfiguration.class.getName());

    /**
     * Default {@link CredentialsProvider} class name when none is specified.
     */
    public static final String DEFAULT_PROVIDER = SystemCredentialsProvider.ProviderImpl.class.getName();

    /**
     * Declarative / JCasC-managed list of restricted credentials and their pre-approved items.
     */
    private List<CredentialRestriction> restrictions;

    /**
     * Immutable declarative snapshot rebuilt atomically on every config load and mutation.
     */
    private transient volatile DeclarativeState declarativeState = DeclarativeState.EMPTY;

    /**
     * Independent runtime persistence store ({@code credentialsApproval.xml}).
     */
    private transient final CredentialsApprovalState runtimeState;

    /**
     * Default constructor loading both declarative configuration and runtime state from disk.
     */
    public CredentialsApprovalConfiguration() {
        this.runtimeState = new CredentialsApprovalState();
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
        super.load();
        DeclarativeState loaded = DeclarativeState.of(this.restrictions);
        this.restrictions = new ArrayList<>(loaded.restrictions);
        this.declarativeState = loaded;
        if (this.runtimeState != null) {
            this.runtimeState.load();
        }
    }

    /**
     * Returns an unmodifiable snapshot of all declaratively configured credential restrictions
     * (JCasC / System Configuration).
     *
     * @return immutable list of {@link CredentialRestriction}s.
     */
    @NonNull
    public List<CredentialRestriction> getRestrictions() {
        return declarativeState.restrictions;
    }

    /**
     * Replaces all declaratively configured credential restrictions and persists the
     * {@link GlobalConfiguration} XML. Does <strong>not</strong> modify runtime approvals stored
     * in {@code credentialsApproval.xml}.
     *
     * @param restrictions the new list of restrictions (may be {@code null} to clear).
     */
    public void setRestrictions(@CheckForNull List<CredentialRestriction> restrictions) {
        synchronized (this) {
            updateDeclarativeState(restrictions, false);
        }
    }

    /**
     * Returns an unmodifiable snapshot of all runtime-granted approvals stored in
     * {@code credentialsApproval.xml}.
     *
     * @return immutable list of {@link RuntimeApproval}s.
     */
    @NonNull
    public List<RuntimeApproval> getRuntimeApprovals() {
        return runtimeState.getSnapshot().approvedItems;
    }

    /**
     * Returns an unmodifiable snapshot of all pending first-use approval requests.
     * Pending entries that are already satisfied by declarative pre-approvals or whose credential
     * is no longer restricted are filtered out.
     *
     * @return immutable list of {@link PendingApproval}s.
     */
    @NonNull
    public List<PendingApproval> getPendingApprovals() {
        DeclarativeState decl = this.declarativeState;
        List<PendingApproval> raw = runtimeState.getSnapshot().pendingApprovals;
        if (raw.isEmpty() || !decl.hasRestrictions()) {
            return List.of();
        }
        List<PendingApproval> visible = new ArrayList<>(raw.size());
        for (PendingApproval p : raw) {
            List<String> preApproved = decl.restrictionIndex.get(new RestrictionKey(p.getProvider(), p.getCredentialId()));
            if (preApproved != null && !matchesAnyPath(preApproved, p.getItemFullName())) {
                visible.add(p);
            }
        }
        return Collections.unmodifiableList(visible);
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
     * If the credential is already restricted, existing pre-approved items are preserved.
     *
     * @param provider     the {@link CredentialsProvider} class name (blank defaults to {@link #DEFAULT_PROVIDER}).
     * @param credentialId the credential ID (must not be blank).
     */
    public synchronized void restrict(@CheckForNull String provider, @NonNull String credentialId) {
        String normProvider = normalizeProvider(provider);
        String normCredId = requireCredentialId(credentialId);
        RestrictionKey key = new RestrictionKey(normProvider, normCredId);
        if (declarativeState.restrictionIndex.containsKey(key)) {
            return;
        }
        List<CredentialRestriction> next = new ArrayList<>(declarativeState.restrictions);
        next.add(new CredentialRestriction(normProvider, normCredId, List.of()));
        updateDeclarativeState(next, false);
    }

    /**
     * Removes the restriction and any runtime approvals/pending requests for a credential in the default store.
     *
     * @param credentialId the credential ID.
     * @return {@code true} if a restriction was removed.
     */
    public synchronized boolean unrestrict(@NonNull String credentialId) {
        return unrestrict(DEFAULT_PROVIDER, credentialId);
    }

    /**
     * Removes the restriction and any runtime approvals/pending requests for a credential in the specified store.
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
        boolean removed = false;
        if (declarativeState.restrictionIndex.containsKey(key)) {
            List<CredentialRestriction> next = new ArrayList<>(declarativeState.restrictions.size());
            for (CredentialRestriction r : declarativeState.restrictions) {
                if (!key.equals(new RestrictionKey(r.getProvider(), r.getCredentialId()))) {
                    next.add(r);
                }
            }
            updateDeclarativeState(next, false);
            removed = true;
        }
        runtimeState.removeByCredentialKeys(Set.of(key));
        return removed;
    }

    /**
     * Grants a runtime approval for an item or folder full name to use the specified restricted
     * credential in the default store. Persists to {@code credentialsApproval.xml} without
     * modifying JCasC-managed pre-approvals.
     *
     * <p>If the credential is not yet marked restricted, it is also marked restricted.
     *
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the runtime approval was newly added.
     */
    public boolean approve(@NonNull String credentialId, @NonNull String itemFullName) {
        return approve(DEFAULT_PROVIDER, credentialId, itemFullName);
    }

    /**
     * Grants a runtime approval for an item or folder full name to use the specified restricted
     * credential in the given store. Persists to {@code credentialsApproval.xml} without
     * modifying JCasC-managed pre-approvals.
     *
     * <p>If the credential is not yet marked restricted, it is also marked restricted.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the runtime approval was newly added.
     */
    public boolean approve(@CheckForNull String provider, @NonNull String credentialId,
                           @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normCredId = requireCredentialId(credentialId);
        String normItem = requireItemFullName(itemFullName);
        if (!declarativeState.restrictionIndex.containsKey(new RestrictionKey(normProvider, normCredId))) {
            restrict(normProvider, normCredId);
        }
        return runtimeState.approve(normProvider, normCredId, normItem);
    }

    /**
     * Revokes a runtime approval for an item or folder full name from a restricted credential in
     * the default store. Does not modify JCasC-managed pre-approvals.
     *
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the runtime approval was removed.
     */
    public boolean revoke(@NonNull String credentialId, @NonNull String itemFullName) {
        return revoke(DEFAULT_PROVIDER, credentialId, itemFullName);
    }

    /**
     * Revokes a runtime approval for an item or folder full name from a restricted credential in
     * the specified store. Does not modify JCasC-managed pre-approvals.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the runtime approval was removed.
     */
    public boolean revoke(@CheckForNull String provider, @NonNull String credentialId,
                          @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        return runtimeState.revoke(normProvider, normCredId, normItem);
    }

    /**
     * Approves a pending first-use request, atomically recording a runtime approval in
     * {@code credentialsApproval.xml} and removing the pending entry.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if a matching pending request was approved.
     */
    public boolean approvePending(@CheckForNull String provider, @NonNull String credentialId,
                                  @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        return runtimeState.approvePending(normProvider, normCredId, normItem);
    }

    /**
     * Rejects and removes a pending first-use approval request without granting access.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if a matching pending request was removed.
     */
    public boolean rejectPending(@CheckForNull String provider, @NonNull String credentialId,
                                 @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        return runtimeState.rejectPending(normProvider, normCredId, normItem);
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
        return declarativeState.restrictionIndex.containsKey(new RestrictionKey(normalizeProvider(provider), normCredId));
    }

    /**
     * Checks whether the specified item or folder full name is approved to use the credential in
     * the given store. Returns {@code true} if the credential is not restricted or if the item
     * (or an ancestor folder separated by an exact {@code '/'} boundary) matches either the
     * declarative pre-approved list or the runtime approvals state.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the target item or folder full name.
     * @return {@code true} if allowed, {@code false} if blocked.
     */
    public boolean isApproved(@CheckForNull String provider, @CheckForNull String credentialId,
                              @CheckForNull String itemFullName) {
        DeclarativeState decl = this.declarativeState;
        if (!decl.hasRestrictions()) {
            return true;
        }
        String normCredId = normalizeCredentialId(credentialId);
        if (normCredId == null) {
            return false;
        }
        RestrictionKey key = new RestrictionKey(normalizeProvider(provider), normCredId);
        List<String> preApprovedPaths = decl.restrictionIndex.get(key);
        if (preApprovedPaths == null) {
            return true;
        }
        String normTarget = normalizeItemFullName(itemFullName);
        if (normTarget == null) {
            return false;
        }
        if (matchesAnyPath(preApprovedPaths, normTarget)) {
            return true;
        }
        return runtimeState.getSnapshot().isApproved(key, normTarget);
    }

    /**
     * {@inheritDoc}
     *
     * <p>Updates only declarative pre-approved restrictions; runtime approvals in
     * {@code credentialsApproval.xml} are never overwritten by stale System Configuration form saves.
     */
    @Override
    public synchronized boolean configure(StaplerRequest2 req, JSONObject json) throws FormException {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        List<CredentialRestriction> bound = req.bindJSONToList(CredentialRestriction.class, json.get("restrictions"));
        updateDeclarativeState(bound, false);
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

    /**
     * Stapler endpoint wired to the Runtime Approvals table to revoke a runtime approval.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return HTTP 200 on success or 400 on invalid input.
     */
    @RequirePOST
    @Restricted(NoExternalUse.class)
    public HttpResponse doRevokeRuntimeApproval(@QueryParameter String provider,
                                                @QueryParameter String credentialId,
                                                @QueryParameter String itemFullName) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_BAD_REQUEST,
                    "credentialId and itemFullName must be non-empty");
        }
        revoke(provider, normCredId, normItem);
        return HttpResponses.ok();
    }

    /**
     * Removes any restriction, runtime approval, and pending request for a deleted credential so a
     * future credential reusing the same ID cannot inherit stale approvals.
     */
    static void onCredentialRemoved(@CheckForNull String providerClassName, @CheckForNull Credentials credentials) {
        if (!(credentials instanceof IdCredentials idCredentials)) {
            return;
        }
        onCredentialsRemoved(providerClassName, List.of(idCredentials));
    }

    /**
     * Removes restrictions, runtime approvals, and pending requests for all credentials in a deleted domain.
     */
    static void onCredentialsRemoved(@CheckForNull String providerClassName,
                                     @CheckForNull Collection<? extends Credentials> removedCredentials) {
        if (removedCredentials == null || removedCredentials.isEmpty()) {
            return;
        }
        CredentialsApprovalConfiguration config = get();
        if (config == null) {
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
        config.removeByCredentialKeys(keysToRemove);
    }

    private synchronized void removeByCredentialKeys(@NonNull Set<RestrictionKey> keysToRemove) {
        if (declarativeState.hasRestrictions()) {
            boolean changed = false;
            List<CredentialRestriction> nextRestrictions = new ArrayList<>(declarativeState.restrictions.size());
            for (CredentialRestriction r : declarativeState.restrictions) {
                if (keysToRemove.contains(new RestrictionKey(r.getProvider(), r.getCredentialId()))) {
                    changed = true;
                } else {
                    nextRestrictions.add(r);
                }
            }
            if (changed) {
                LOGGER.log(Level.FINE, "Cleaned up credential restrictions for removed credentials: {0}", keysToRemove);
                updateDeclarativeState(nextRestrictions, true);
            }
        }
        runtimeState.removeByCredentialKeys(keysToRemove);
    }

    void onItemLocationChanged(@CheckForNull String oldFullName, @CheckForNull String newFullName) {
        String oldPath = normalizeItemFullName(oldFullName);
        String newPath = normalizeItemFullName(newFullName);
        if (oldPath == null || newPath == null || oldPath.equals(newPath)) {
            return;
        }
        runtimeState.onItemLocationChanged(oldPath, newPath);
    }

    void onItemDeleted(@CheckForNull String itemFullName) {
        String deletedPath = normalizeItemFullName(itemFullName);
        if (deletedPath == null) {
            return;
        }
        runtimeState.onItemDeleted(deletedPath);
    }

    private void updateDeclarativeState(@CheckForNull List<CredentialRestriction> nextRestrictions,
                                        boolean asSystem) {
        DeclarativeState next = DeclarativeState.of(nextRestrictions);
        this.restrictions = new ArrayList<>(next.restrictions);
        this.declarativeState = next;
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

    static boolean matchesAnyPath(@NonNull List<String> approvedPaths, @NonNull String targetPath) {
        for (String approvedPath : approvedPaths) {
            if (matchesPath(approvedPath, targetPath)) {
                return true;
            }
        }
        return false;
    }

    static boolean isDescendant(@NonNull String basePath, @NonNull String targetPath) {
        return targetPath.length() > basePath.length()
                && targetPath.startsWith(basePath)
                && targetPath.charAt(basePath.length()) == '/';
    }

    @NonNull
    static String normalizeProvider(@CheckForNull String provider) {
        if (provider == null) {
            return DEFAULT_PROVIDER;
        }
        String trimmed = provider.trim();
        return trimmed.isEmpty() ? DEFAULT_PROVIDER : trimmed;
    }

    @CheckForNull
    static String normalizeCredentialId(@CheckForNull String credentialId) {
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
    static String normalizeItemFullName(@CheckForNull String itemFullName) {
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
     * Per-lookup evaluation context that resolves {@link CredentialsApprovalConfiguration},
     * snapshots both declarative and runtime states, and computes the target item full name
     * at most once per lookup call.
     */
    static final class LookupContext {

        static final LookupContext NO_RESTRICTIONS =
                new LookupContext(null, DeclarativeState.EMPTY, CredentialsApprovalState.Snapshot.EMPTY, null);

        @CheckForNull
        private final CredentialsApprovalState runtimeState;
        @NonNull
        private final DeclarativeState declarativeState;
        @NonNull
        private final CredentialsApprovalState.Snapshot runtimeSnapshot;
        @CheckForNull
        private final String itemFullName;

        private LookupContext(@CheckForNull CredentialsApprovalState runtimeState,
                              @NonNull DeclarativeState declarativeState,
                              @NonNull CredentialsApprovalState.Snapshot runtimeSnapshot,
                              @CheckForNull String itemFullName) {
            this.runtimeState = runtimeState;
            this.declarativeState = declarativeState;
            this.runtimeSnapshot = runtimeSnapshot;
            this.itemFullName = itemFullName;
        }

        @NonNull
        static LookupContext forContext(@CheckForNull Object context) {
            CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
            if (config == null) {
                return NO_RESTRICTIONS;
            }
            DeclarativeState decl = config.declarativeState;
            if (!decl.hasRestrictions()) {
                return NO_RESTRICTIONS;
            }
            Item targetItem = resolveEffectiveItem(context);
            String fullName = targetItem != null ? normalizeItemFullName(targetItem.getFullName()) : null;
            return new LookupContext(config.runtimeState, decl, config.runtimeState.getSnapshot(), fullName);
        }

        @CheckForNull
        private static Item resolveEffectiveItem(@CheckForNull Object context) {
            if (context instanceof ItemGroup<?> group) {
                // Support plugins calling lookupCredentialsInItemGroup(type, job.getParent(), ...)
                // during a Stapler request targeting a direct child Item of that group
                // (works for Jenkins root, Folder, and WorkflowMultiBranchProject).
                StaplerRequest2 req = Stapler.getCurrentRequest2();
                if (req != null) {
                    Item ancestor = req.findAncestorObject(Item.class);
                    if (ancestor != null && ancestor.getParent() == group) {
                        return ancestor;
                    }
                }
            }
            if (context instanceof Item item) {
                return item;
            }
            return null;
        }

        boolean hasRestrictions() {
            return declarativeState.hasRestrictions();
        }

        boolean isAllowed(@NonNull CredentialsProvider provider, @NonNull Credentials credentials,
                          boolean recordPending) {
            return isAllowed(provider.getClass().getName(), credentials, recordPending);
        }

        boolean isAllowed(@NonNull String providerClassName, @NonNull Credentials credentials,
                          boolean recordPending) {
            if (!declarativeState.hasRestrictions()) {
                return true;
            }
            if (!(credentials instanceof IdCredentials idCredentials)) {
                return true;
            }
            String normCredId = normalizeCredentialId(idCredentials.getId());
            if (normCredId == null) {
                return true;
            }
            RestrictionKey key = new RestrictionKey(providerClassName, normCredId);
            List<String> preApprovedPaths = declarativeState.restrictionIndex.get(key);
            if (preApprovedPaths == null) {
                return true;
            }
            if (itemFullName == null) {
                return false;
            }
            if (matchesAnyPath(preApprovedPaths, itemFullName) || runtimeSnapshot.isApproved(key, itemFullName)) {
                return true;
            }
            if (recordPending && runtimeState != null) {
                runtimeState.recordPendingIfAbsent(providerClassName, normCredId, itemFullName);
            }
            return false;
        }
    }

    record RestrictionKey(@NonNull String provider, @NonNull String credentialId) {}

    private static final class DeclarativeState {
        static final DeclarativeState EMPTY = new DeclarativeState(List.of(), Map.of());

        final List<CredentialRestriction> restrictions;
        final Map<RestrictionKey, List<String>> restrictionIndex;

        private DeclarativeState(List<CredentialRestriction> restrictions,
                                 Map<RestrictionKey, List<String>> restrictionIndex) {
            this.restrictions = restrictions;
            this.restrictionIndex = restrictionIndex;
        }

        boolean hasRestrictions() {
            return !restrictionIndex.isEmpty();
        }

        static DeclarativeState of(@CheckForNull List<CredentialRestriction> rawRestrictions) {
            if (rawRestrictions == null || rawRestrictions.isEmpty()) {
                return EMPTY;
            }
            Map<RestrictionKey, LinkedHashSet<String>> merged = new LinkedHashMap<>();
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
            if (merged.isEmpty()) {
                return EMPTY;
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
            return new DeclarativeState(
                    Collections.unmodifiableList(normRestrictions),
                    Collections.unmodifiableMap(index));
        }
    }

    /**
     * A restricted credential entry bound to a specific {@link CredentialsProvider} store and its
     * declaratively pre-approved items/folders.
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
     * A runtime approval entry persisted in {@code credentialsApproval.xml}, independent of JCasC.
     */
    public static final class RuntimeApproval {

        private final String provider;
        private final String credentialId;
        private final String itemFullName;
        private final long approvedAt;

        public RuntimeApproval(@NonNull String provider, @NonNull String credentialId,
                               @NonNull String itemFullName, long approvedAt) {
            this.provider = normalizeProvider(provider);
            this.credentialId = credentialId;
            this.itemFullName = itemFullName;
            this.approvedAt = approvedAt;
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

        public long getApprovedAt() {
            return approvedAt;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof RuntimeApproval that)) {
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
     * Synchronizes runtime credential approvals and pending requests when Jenkins items are
     * renamed, moved, or deleted.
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
