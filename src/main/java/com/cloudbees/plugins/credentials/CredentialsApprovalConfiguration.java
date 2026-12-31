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

import com.cloudbees.plugins.credentials.CredentialApprovalsJobAction.ApprovedEntry;
import com.cloudbees.plugins.credentials.common.IdCredentials;
import com.cloudbees.plugins.credentials.domains.Domain;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.ExtensionList;
import hudson.XmlFile;
import hudson.model.Describable;
import hudson.model.Descriptor;
import hudson.model.Item;
import hudson.model.ItemGroup;
import hudson.model.ModelObject;
import hudson.model.Saveable;
import hudson.model.User;
import hudson.model.listeners.ItemListener;
import hudson.model.listeners.SaveableListener;
import hudson.security.ACL;
import hudson.security.ACLContext;
import hudson.util.FormValidation;
import hudson.util.HttpResponses;
import hudson.util.ListBoxModel;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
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
import net.sf.json.JSONArray;
import net.sf.json.JSONNull;
import net.sf.json.JSONObject;
import org.jenkinsci.Symbol;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.Beta;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.HttpResponse;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.interceptor.RequirePOST;
import org.springframework.security.core.Authentication;

/**
 * Central, downgrade-safe configuration for restricting individual credentials to explicitly
 * approved {@link Item} / {@link ItemGroup} full names, and for managing pending first-use
 * approval requests.
 *
 * <p>Every restriction, runtime approval, pending request, and cleanup hook is keyed by the full
 * store identity {@code (provider, storeContext, credentialId)}, ensuring that separate folder or
 * user stores under the same {@link CredentialsProvider} never collide.
 *
 * <p>Storage is split into two independent persistence layers:
 * <ul>
 *   <li><strong>Declarative / JCasC-managed configuration</strong> (this {@link GlobalConfiguration}):
 *       declares which {@code (provider, storeContext, credentialId)} credentials are restricted and
 *       any pre-approved items/folders. Reloading JCasC or saving the System Configuration page only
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
@Restricted(Beta.class)
public final class CredentialsApprovalConfiguration extends GlobalConfiguration {

    private static final Logger LOGGER = Logger.getLogger(CredentialsApprovalConfiguration.class.getName());

    /**
     * Default {@link CredentialsProvider} class name when none is specified.
     */
    public static final String DEFAULT_PROVIDER = SystemCredentialsProvider.ProviderImpl.class.getName();

    /**
     * Re-entrancy guard while resolving a credential's owning store context.
     */
    private static final ThreadLocal<Boolean> RESOLVING_STORE_CONTEXT = ThreadLocal.withInitial(() -> Boolean.FALSE);

    /**
     * Re-entrancy guard while reconciling store deletions.
     */
    private static final ThreadLocal<Boolean> RECONCILING = ThreadLocal.withInitial(() -> Boolean.FALSE);

    /**
     * Move guard depth so in-flight moves (e.g. {@code doDoMove}) never trigger premature cleanup.
     */
    private static final ThreadLocal<Integer> MOVE_DEPTH = ThreadLocal.withInitial(() -> 0);

    /**
     * Declarative / JCasC-managed list of restricted credentials and their pre-approved items.
     */
    private List<CredentialRestriction> restrictions;

    /**
     * Immutable declarative snapshot rebuilt atomically on every config load and mutation.
     */
    private transient volatile DeclarativeState declarativeState = DeclarativeState.EMPTY;

    /**
     * Set to {@code true} if the configuration XML exists on disk but failed to load. When
     * {@code true}, lookups fail closed instead of silently treating the system as unrestricted.
     */
    private transient volatile boolean loadFailed;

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
     * Returns {@code true} if the declarative XML failed to parse and lookups are failing closed.
     */
    boolean isLoadFailed() {
        return loadFailed;
    }

    /**
     * Package-private access to runtime state for tests.
     */
    CredentialsApprovalState getRuntimeState() {
        return runtimeState;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public synchronized void load() {
        XmlFile xml = getConfigFile();
        if (xml.exists()) {
            List<CredentialRestriction> prevRestrictions = this.restrictions;
            DeclarativeState prevState = this.declarativeState;
            this.restrictions = null;
            try {
                xml.unmarshal(this);
            } catch (IOException | RuntimeException e) {
                LOGGER.log(Level.SEVERE,
                        "Failed to load " + xml + "; failing closed until valid configuration is restored", e);
                this.restrictions = prevRestrictions;
                this.declarativeState = prevState;
                this.loadFailed = true;
                if (this.runtimeState != null) {
                    this.runtimeState.load();
                }
                return;
            }
        } else {
            this.restrictions = null;
        }
        DeclarativeState loaded = DeclarativeState.of(this.restrictions);
        this.restrictions = new ArrayList<>(loaded.restrictions);
        this.declarativeState = loaded;
        this.loadFailed = false;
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
        if (restrictions != null) {
            for (CredentialRestriction r : restrictions) {
                if (r == null) {
                    continue;
                }
                String normProvider = normalizeProvider(r.getProvider());
                validateProviderExists(normProvider);
                String normCredId = normalizeCredentialId(r.getCredentialId());
                if (normCredId == null) {
                    LOGGER.log(Level.WARNING, "Ignoring credential restriction with blank credentialId for provider {0}",
                            normProvider);
                } else if (!credentialExistsInStore(normProvider, r.getStoreContext(), normCredId)) {
                    LOGGER.log(Level.WARNING,
                            "Restricted credential ''{0}'' was not found in store ''{1}'' ({2})",
                            new Object[]{normCredId, r.getStoreContext(), normProvider});
                }
            }
        }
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
            RestrictionKey key = new RestrictionKey(p.getProvider(), p.getStoreContext(), p.getCredentialId());
            List<String> preApproved = decl.restrictionIndex.get(key);
            if (preApproved != null && !matchesAnyPath(preApproved, p.getItemFullName())) {
                visible.add(p);
            }
        }
        return Collections.unmodifiableList(visible);
    }

    boolean hasAnyRestrictionsOrApprovals() {
        if (loadFailed || declarativeState.hasRestrictions()) {
            return true;
        }
        CredentialsApprovalState.Snapshot rt = runtimeState.getSnapshot();
        return !rt.approvedItems.isEmpty() || !rt.pendingApprovals.isEmpty();
    }

    @NonNull
    List<ApprovedEntry> getApprovedEntriesForItem(@NonNull Item item) {
        DeclarativeState decl = this.declarativeState;
        CredentialsApprovalState.Snapshot rt = runtimeState.getSnapshot();
        if (!decl.hasRestrictions() && rt.approvedItems.isEmpty()) {
            return List.of();
        }
        CredentialsApprovalScope.Scope scope = CredentialsApprovalScope.resolveFor(item);
        String targetPath = scope.getApprovalPath();
        boolean inherit = scope.isInheritParentApprovals();
        List<ApprovedEntry> result = new ArrayList<>();
        Set<RestrictionKey> seen = new HashSet<>();

        for (CredentialRestriction r : decl.restrictions) {
            RestrictionKey key = new RestrictionKey(r.getProvider(), r.getStoreContext(), r.getCredentialId());
            List<String> paths = decl.restrictionIndex.get(key);
            if (paths != null) {
                String matched = findMatchingPath(paths, targetPath, inherit);
                if (matched != null && seen.add(key)) {
                    result.add(new ApprovedEntry(
                            key.provider(), key.storeContext(), key.credentialId(),
                            matched, Messages.CredentialsApproval_SourcePreApproved(), false));
                }
            }
        }
        for (RuntimeApproval a : rt.approvedItems) {
            RestrictionKey key = new RestrictionKey(a.getProvider(), a.getStoreContext(), a.getCredentialId());
            if (!decl.restrictionIndex.containsKey(key)) {
                continue;
            }
            boolean matches = inherit
                    ? matchesPath(a.getItemFullName(), targetPath)
                    : a.getItemFullName().equals(targetPath);
            if (matches && seen.add(key)) {
                result.add(new ApprovedEntry(
                        key.provider(), key.storeContext(), key.credentialId(),
                        a.getItemFullName(), Messages.CredentialsApproval_SourceRuntime(), true));
            }
        }
        return Collections.unmodifiableList(result);
    }

    @NonNull
    List<PendingApproval> getPendingApprovalsForItem(@NonNull Item item) {
        List<PendingApproval> all = getPendingApprovals();
        if (all.isEmpty()) {
            return List.of();
        }
        String itemPath = normalizeItemFullName(item.getFullName());
        String scopePath = CredentialsApprovalScope.resolveFor(item).getApprovalPath();
        List<PendingApproval> result = new ArrayList<>();
        for (PendingApproval p : all) {
            if (p.getItemFullName().equals(itemPath) || p.getItemFullName().equals(scopePath)) {
                result.add(p);
            }
        }
        return Collections.unmodifiableList(result);
    }

    /**
     * Marks a credential in the default System store as restricted without approving any items yet.
     */
    synchronized void restrict(@NonNull String credentialId) {
        restrict(DEFAULT_PROVIDER, "", credentialId);
    }

    /**
     * Marks a credential in the specified provider and store context as restricted without approving
     * any items yet. If the credential is already restricted, existing pre-approved items are
     * preserved.
     *
     * @param provider     the {@link CredentialsProvider} class name (blank defaults to {@link #DEFAULT_PROVIDER}).
     * @param storeContext the store owner context (empty string for System store, folder full name, or {@code user:<id>}).
     * @param credentialId the credential ID (must not be blank).
     */
    public synchronized void restrict(@CheckForNull String provider,
                                      @CheckForNull String storeContext,
                                      @NonNull String credentialId) {
        String normProvider = normalizeProvider(provider);
        validateProviderExists(normProvider);
        String normStore = normalizeStoreContext(storeContext);
        String normCredId = requireCredentialId(credentialId);
        RestrictionKey key = new RestrictionKey(normProvider, normStore, normCredId);
        if (declarativeState.restrictionIndex.containsKey(key)) {
            return;
        }
        List<CredentialRestriction> next = new ArrayList<>(declarativeState.restrictions);
        next.add(new CredentialRestriction(normProvider, normStore, normCredId, List.of()));
        updateDeclarativeState(next, false);
    }

    /**
     * Removes the restriction and any runtime approvals/pending requests for a credential in the
     * specified store.
     */
    synchronized boolean unrestrict(@CheckForNull String provider,
                                    @CheckForNull String storeContext,
                                    @NonNull String credentialId) {
        String normProvider = normalizeProvider(provider);
        String normStore = normalizeStoreContext(storeContext);
        String normCredId = normalizeCredentialId(credentialId);
        if (normCredId == null) {
            return false;
        }
        RestrictionKey key = new RestrictionKey(normProvider, normStore, normCredId);
        boolean removed = false;
        if (declarativeState.restrictionIndex.containsKey(key)) {
            List<CredentialRestriction> next = new ArrayList<>(declarativeState.restrictions.size());
            for (CredentialRestriction r : declarativeState.restrictions) {
                if (!key.equals(new RestrictionKey(r.getProvider(), r.getStoreContext(), r.getCredentialId()))) {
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
     * Grants a runtime approval in the default System store.
     */
    boolean approve(@NonNull String credentialId, @NonNull String itemFullName) {
        return approve(DEFAULT_PROVIDER, "", credentialId, itemFullName);
    }

    /**
     * Grants a runtime approval for an item or folder full name to use the specified restricted
     * credential in the given store. Persists to {@code credentialsApproval.xml} without
     * modifying JCasC-managed pre-approvals.
     *
     * <p>If the credential is not yet marked restricted, it is also marked restricted.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the runtime approval was newly added.
     */
    public boolean approve(@CheckForNull String provider,
                           @CheckForNull String storeContext,
                           @NonNull String credentialId,
                           @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normStore = normalizeStoreContext(storeContext);
        String normCredId = requireCredentialId(credentialId);
        String normItem = requireItemFullName(itemFullName);
        if (!declarativeState.restrictionIndex.containsKey(new RestrictionKey(normProvider, normStore, normCredId))) {
            restrict(normProvider, normStore, normCredId);
        }
        return runtimeState.approve(normProvider, normStore, normCredId, normItem);
    }

    /**
     * Revokes a runtime approval in the default System store.
     */
    boolean revoke(@NonNull String credentialId, @NonNull String itemFullName) {
        return revoke(DEFAULT_PROVIDER, "", credentialId, itemFullName);
    }

    /**
     * Revokes a runtime approval for an item or folder full name from a restricted credential in
     * the specified store. Does not modify JCasC-managed pre-approvals.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if the runtime approval was removed.
     */
    public boolean revoke(@CheckForNull String provider,
                          @CheckForNull String storeContext,
                          @NonNull String credentialId,
                          @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normStore = normalizeStoreContext(storeContext);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        return runtimeState.revoke(normProvider, normStore, normCredId, normItem);
    }

    /**
     * Approves a pending first-use request, atomically recording a runtime approval in
     * {@code credentialsApproval.xml} and removing the pending entry.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if a matching pending request was approved.
     */
    public boolean approvePending(@CheckForNull String provider,
                                  @CheckForNull String storeContext,
                                  @NonNull String credentialId,
                                  @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normStore = normalizeStoreContext(storeContext);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        return runtimeState.approvePending(normProvider, normStore, normCredId, normItem);
    }

    /**
     * Rejects and removes a pending first-use approval request without granting access.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the item or folder full name.
     * @return {@code true} if a matching pending request was removed.
     */
    public boolean rejectPending(@CheckForNull String provider,
                                 @CheckForNull String storeContext,
                                 @NonNull String credentialId,
                                 @NonNull String itemFullName) {
        String normProvider = normalizeProvider(provider);
        String normStore = normalizeStoreContext(storeContext);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return false;
        }
        return runtimeState.rejectPending(normProvider, normStore, normCredId, normItem);
    }

    /**
     * Returns {@code true} if the specified credential in the given store is currently restricted.
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @return {@code true} if restricted.
     */
    public boolean isRestricted(@CheckForNull String provider,
                                @CheckForNull String storeContext,
                                @CheckForNull String credentialId) {
        String normCredId = normalizeCredentialId(credentialId);
        if (normCredId == null) {
            return false;
        }
        RestrictionKey key = new RestrictionKey(
                normalizeProvider(provider), normalizeStoreContext(storeContext), normCredId);
        return declarativeState.restrictionIndex.containsKey(key);
    }

    /**
     * Checks whether the specified item or folder full name is approved to use the credential in
     * the given store. Returns {@code false} if configuration failed to load (fail-closed).
     *
     * @param provider     the {@link CredentialsProvider} class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the target item or folder full name.
     * @return {@code true} if allowed, {@code false} if blocked.
     */
    public boolean isApproved(@CheckForNull String provider,
                              @CheckForNull String storeContext,
                              @CheckForNull String credentialId,
                              @CheckForNull String itemFullName) {
        if (loadFailed) {
            return false;
        }
        DeclarativeState decl = this.declarativeState;
        if (!decl.hasRestrictions()) {
            return true;
        }
        String normCredId = normalizeCredentialId(credentialId);
        if (normCredId == null) {
            return false;
        }
        RestrictionKey key = new RestrictionKey(
                normalizeProvider(provider), normalizeStoreContext(storeContext), normCredId);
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
        return runtimeState.getSnapshot().isApproved(key, normTarget, true);
    }

    /**
     * Returns a localized label such as {@code "prod-db (needs approval)"} when {@code credentialId}
     * exists in a store visible to {@code item}, is restricted, and is not approved for {@code item}.
     * Returns {@code null} otherwise.
     */
    @CheckForNull
    @Restricted(NoExternalUse.class)
    public static String getUnapprovedLabelForItem(@CheckForNull Item item, @CheckForNull String credentialId) {
        if (item == null) {
            return null;
        }
        String normCredId = normalizeCredentialId(credentialId);
        if (normCredId == null) {
            return null;
        }
        CredentialsApprovalConfiguration config = get();
        if (config == null) {
            return null;
        }
        if (config.loadFailed) {
            return Messages.CredentialsApproval_NeedsApproval(normCredId);
        }
        DeclarativeState decl = config.declarativeState;
        if (!decl.hasRestrictions()) {
            return null;
        }
        CredentialsApprovalScope.Scope scope = CredentialsApprovalScope.resolveFor(item);
        CredentialsApprovalState.Snapshot rt = config.runtimeState.getSnapshot();
        ModelObject current = item.getParent();
        while (current != null) {
            String storeCtx = storeContextOf(current);
            for (CredentialsProvider p : CredentialsProvider.all()) {
                if (!p.isEnabled(item)) {
                    continue;
                }
                RestrictionKey key = new RestrictionKey(p.getClass().getName(), storeCtx, normCredId);
                List<String> preApproved = decl.restrictionIndex.get(key);
                if (preApproved == null) {
                    continue;
                }
                if (storeContainsCredentialId(p, current, normCredId)) {
                    boolean allowed = matchesPathList(preApproved, scope.getApprovalPath(), scope.isInheritParentApprovals())
                            || rt.isApproved(key, scope.getApprovalPath(), scope.isInheritParentApprovals());
                    return allowed ? null : Messages.CredentialsApproval_NeedsApproval(normCredId);
                }
            }
            if (current instanceof Item currentItem) {
                current = currentItem.getParent();
            } else {
                break;
            }
        }
        return null;
    }

    /**
     * {@inheritDoc}
     *
     * <p>Updates only declarative pre-approved restrictions; runtime approvals in
     * {@code credentialsApproval.xml} are never overwritten by stale System Configuration form saves.
     * If the submitted form omits the approval section entirely, existing restrictions are preserved
     * (fail-closed).
     */
    @Override
    public synchronized boolean configure(StaplerRequest2 req, JSONObject json) throws FormException {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        if (json == null || (!json.has("restrictionsConfigured") && !json.has("restrictions"))) {
            LOGGER.log(Level.WARNING,
                    "System configuration submit omitted credential approval section; preserving existing restrictions");
            return true;
        }
        List<CredentialRestriction> bound = bindAndValidateRestrictions(req, json);
        updateDeclarativeState(bound, false);
        return true;
    }

    @NonNull
    private static List<CredentialRestriction> bindAndValidateRestrictions(
            @NonNull StaplerRequest2 req, @NonNull JSONObject json) throws FormException {
        Object raw = json.get("restrictions");
        if (raw == null || raw instanceof JSONNull) {
            return List.of();
        }
        List<CredentialRestriction> bound = new ArrayList<>();
        if (raw instanceof JSONArray arr) {
            for (Object elem : arr) {
                if (elem instanceof JSONObject obj) {
                    bound.add(bindSingleRestriction(req, obj));
                }
            }
        } else if (raw instanceof JSONObject obj) {
            bound.add(bindSingleRestriction(req, obj));
        } else {
            throw new FormException("Invalid credential restrictions payload", "restrictions");
        }
        return bound;
    }

    @NonNull
    private static CredentialRestriction bindSingleRestriction(
            @NonNull StaplerRequest2 req, @NonNull JSONObject obj) throws FormException {
        CredentialRestriction.DescriptorImpl desc =
                ExtensionList.lookupSingleton(CredentialRestriction.DescriptorImpl.class);
        CredentialRestriction restriction = desc.newInstance(req, obj);
        if (restriction == null) {
            throw new FormException("Invalid credential restriction entry", "restrictions");
        }
        return restriction;
    }

    /**
     * Stapler endpoint wired to the Pending Approvals table to approve a pending first-use request.
     */
    @RequirePOST
    @Restricted(NoExternalUse.class)
    public HttpResponse doApprovePending(@QueryParameter String provider,
                                         @QueryParameter String storeContext,
                                         @QueryParameter String credentialId,
                                         @QueryParameter String itemFullName) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_BAD_REQUEST,
                    "credentialId and itemFullName must be non-empty");
        }
        approvePending(provider, normalizeStoreContext(storeContext), normCredId, normItem);
        return HttpResponses.ok();
    }

    /**
     * Stapler endpoint wired to the Pending Approvals table to reject a pending first-use request.
     */
    @RequirePOST
    @Restricted(NoExternalUse.class)
    public HttpResponse doRejectPending(@QueryParameter String provider,
                                        @QueryParameter String storeContext,
                                        @QueryParameter String credentialId,
                                        @QueryParameter String itemFullName) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_BAD_REQUEST,
                    "credentialId and itemFullName must be non-empty");
        }
        rejectPending(provider, normalizeStoreContext(storeContext), normCredId, normItem);
        return HttpResponses.ok();
    }

    /**
     * Stapler endpoint wired to the Runtime Approvals table to revoke a runtime approval.
     */
    @RequirePOST
    @Restricted(NoExternalUse.class)
    public HttpResponse doRevokeRuntimeApproval(@QueryParameter String provider,
                                                @QueryParameter String storeContext,
                                                @QueryParameter String credentialId,
                                                @QueryParameter String itemFullName) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        String normCredId = normalizeCredentialId(credentialId);
        String normItem = normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_BAD_REQUEST,
                    "credentialId and itemFullName must be non-empty");
        }
        revoke(provider, normalizeStoreContext(storeContext), normCredId, normItem);
        return HttpResponses.ok();
    }

    static boolean isMoveInProgress() {
        return MOVE_DEPTH.get() > 0;
    }

    static void beginMove() {
        MOVE_DEPTH.set(MOVE_DEPTH.get() + 1);
    }

    static void endMove() {
        int next = MOVE_DEPTH.get() - 1;
        if (next <= 0) {
            MOVE_DEPTH.remove();
        } else {
            MOVE_DEPTH.set(next);
        }
    }

    /**
     * Migrates a credential's restriction, runtime approvals, and pending requests when moved
     * between two different stores (e.g., folder A to folder B, or System to a folder).
     */
    static void onCredentialMoved(@NonNull CredentialsStore sourceStore,
                                  @NonNull CredentialsStore destStore,
                                  @NonNull Credentials credentials) {
        if (!(credentials instanceof IdCredentials idCredentials)) {
            return;
        }
        CredentialsProvider srcProvider = sourceStore.getProvider();
        CredentialsProvider dstProvider = destStore.getProvider();
        if (srcProvider == null || dstProvider == null) {
            return;
        }
        String normCredId = normalizeCredentialId(idCredentials.getId());
        if (normCredId == null) {
            return;
        }
        RestrictionKey srcKey = new RestrictionKey(
                srcProvider.getClass().getName(), storeContextOf(sourceStore.getContext()), normCredId);
        RestrictionKey dstKey = new RestrictionKey(
                dstProvider.getClass().getName(), storeContextOf(destStore.getContext()), normCredId);
        if (srcKey.equals(dstKey)) {
            return;
        }
        CredentialsApprovalConfiguration config = get();
        if (config == null) {
            return;
        }
        config.migrateRestrictionKey(srcKey, dstKey);
    }

    private synchronized void migrateRestrictionKey(@NonNull RestrictionKey source, @NonNull RestrictionKey destination) {
        if (declarativeState.restrictionIndex.containsKey(source)) {
            List<CredentialRestriction> next = new ArrayList<>(declarativeState.restrictions.size());
            for (CredentialRestriction r : declarativeState.restrictions) {
                RestrictionKey rk = new RestrictionKey(r.getProvider(), r.getStoreContext(), r.getCredentialId());
                if (source.equals(rk)) {
                    next.add(new CredentialRestriction(
                            destination.provider(), destination.storeContext(), destination.credentialId(),
                            r.getApprovedItems()));
                } else {
                    next.add(r);
                }
            }
            updateDeclarativeState(next, true);
        }
        runtimeState.migrateCredentialKey(source, destination);
    }

    synchronized void reconcileStore(@NonNull String provider,
                                     @NonNull String storeContext,
                                     @NonNull Set<String> liveCredentialIds) {
        String normProvider = normalizeProvider(provider);
        String normStore = normalizeStoreContext(storeContext);
        Set<RestrictionKey> keysToRemove = new HashSet<>();
        for (RestrictionKey key : declarativeState.restrictionIndex.keySet()) {
            if (normProvider.equals(key.provider())
                    && normStore.equals(key.storeContext())
                    && !liveCredentialIds.contains(key.credentialId())) {
                keysToRemove.add(key);
            }
        }
        for (RestrictionKey key : runtimeState.collectStoreKeys(normProvider, normStore)) {
            if (!liveCredentialIds.contains(key.credentialId())) {
                keysToRemove.add(key);
            }
        }
        if (!keysToRemove.isEmpty()) {
            removeByCredentialKeys(keysToRemove);
        }
    }

    private synchronized void removeByCredentialKeys(@NonNull Set<RestrictionKey> keysToRemove) {
        if (declarativeState.hasRestrictions()) {
            boolean changed = false;
            List<CredentialRestriction> nextRestrictions = new ArrayList<>(declarativeState.restrictions.size());
            for (CredentialRestriction r : declarativeState.restrictions) {
                if (keysToRemove.contains(new RestrictionKey(r.getProvider(), r.getStoreContext(), r.getCredentialId()))) {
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

    synchronized void onItemLocationChanged(@CheckForNull String oldFullName, @CheckForNull String newFullName) {
        String oldPath = normalizeItemFullName(oldFullName);
        String newPath = normalizeItemFullName(newFullName);
        if (oldPath == null || newPath == null || oldPath.equals(newPath)) {
            return;
        }
        if (declarativeState.hasRestrictions()) {
            boolean sameParent = parentOf(oldPath).equals(parentOf(newPath));
            boolean changed = false;
            List<CredentialRestriction> nextRestrictions = new ArrayList<>(declarativeState.restrictions.size());
            for (CredentialRestriction r : declarativeState.restrictions) {
                String storeCtx = r.getStoreContext();
                String nextStoreCtx = CredentialsApprovalState.remapPath(storeCtx, oldPath, newPath);
                if (!nextStoreCtx.equals(storeCtx)) {
                    changed = true;
                }
                List<ApprovedItem> nextApproved = new ArrayList<>(r.getApprovedItems().size());
                boolean itemsChanged = false;
                for (ApprovedItem item : r.getApprovedItems()) {
                    String path = item.getFullName();
                    if (path.equals(oldPath)) {
                        itemsChanged = true;
                        if (sameParent) {
                            nextApproved.add(new ApprovedItem(newPath));
                        }
                    } else if (isDescendant(oldPath, path)) {
                        itemsChanged = true;
                        if (sameParent) {
                            nextApproved.add(new ApprovedItem(newPath + path.substring(oldPath.length())));
                        }
                    } else {
                        nextApproved.add(item);
                    }
                }
                if (itemsChanged) {
                    changed = true;
                }
                if (!nextStoreCtx.equals(storeCtx) || itemsChanged) {
                    nextRestrictions.add(new CredentialRestriction(
                            r.getProvider(), nextStoreCtx, r.getCredentialId(), nextApproved));
                } else {
                    nextRestrictions.add(r);
                }
            }
            if (changed) {
                LOGGER.log(Level.FINE, "Updated declarative credential approvals for item move {0} -> {1} (sameParent={2})",
                        new Object[]{oldPath, newPath, sameParent});
                updateDeclarativeState(nextRestrictions, true);
            }
        }
        runtimeState.onItemLocationChanged(oldPath, newPath);
    }

    synchronized void onItemDeleted(@CheckForNull String itemFullName) {
        String deletedPath = normalizeItemFullName(itemFullName);
        if (deletedPath == null) {
            return;
        }
        if (declarativeState.hasRestrictions()) {
            boolean changed = false;
            List<CredentialRestriction> nextRestrictions = new ArrayList<>(declarativeState.restrictions.size());
            for (CredentialRestriction r : declarativeState.restrictions) {
                String storeCtx = r.getStoreContext();
                if (!storeCtx.isEmpty() && matchesPath(deletedPath, storeCtx)) {
                    changed = true;
                    continue;
                }
                List<ApprovedItem> nextApproved = new ArrayList<>(r.getApprovedItems().size());
                boolean itemsChanged = false;
                for (ApprovedItem item : r.getApprovedItems()) {
                    if (matchesPath(deletedPath, item.getFullName())) {
                        itemsChanged = true;
                    } else {
                        nextApproved.add(item);
                    }
                }
                if (itemsChanged) {
                    changed = true;
                    nextRestrictions.add(new CredentialRestriction(
                            r.getProvider(), storeCtx, r.getCredentialId(), nextApproved));
                } else {
                    nextRestrictions.add(r);
                }
            }
            if (changed) {
                LOGGER.log(Level.FINE, "Removed declarative credential approvals for deleted item {0}", deletedPath);
                updateDeclarativeState(nextRestrictions, true);
            }
        }
        runtimeState.onItemDeleted(deletedPath);
    }

    @SuppressWarnings("try")
    private void updateDeclarativeState(@CheckForNull List<CredentialRestriction> nextRestrictions,
                                        boolean asSystem) {
        DeclarativeState next = DeclarativeState.of(nextRestrictions);
        this.restrictions = new ArrayList<>(next.restrictions);
        this.declarativeState = next;
        this.loadFailed = false;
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

    private static boolean matchesPathList(@NonNull List<String> approvedPaths,
                                           @NonNull String targetPath,
                                           boolean inheritParentApprovals) {
        return inheritParentApprovals
                ? matchesAnyPath(approvedPaths, targetPath)
                : approvedPaths.contains(targetPath);
    }

    @CheckForNull
    private static String findMatchingPath(@NonNull List<String> approvedPaths,
                                           @NonNull String targetPath,
                                           boolean inheritParentApprovals) {
        for (String path : approvedPaths) {
            if (inheritParentApprovals ? matchesPath(path, targetPath) : path.equals(targetPath)) {
                return path;
            }
        }
        return null;
    }

    static boolean isDescendant(@NonNull String basePath, @NonNull String targetPath) {
        return targetPath.length() > basePath.length()
                && targetPath.startsWith(basePath)
                && targetPath.charAt(basePath.length()) == '/';
    }

    @NonNull
    private static String parentOf(@NonNull String normalizedPath) {
        int lastSlash = normalizedPath.lastIndexOf('/');
        return lastSlash < 0 ? "" : normalizedPath.substring(0, lastSlash);
    }

    @NonNull
    static String normalizeProvider(@CheckForNull String provider) {
        if (provider == null) {
            return DEFAULT_PROVIDER;
        }
        String trimmed = provider.trim();
        return trimmed.isEmpty() ? DEFAULT_PROVIDER : trimmed;
    }

    @NonNull
    static String normalizeStoreContext(@CheckForNull String storeContext) {
        if (storeContext == null) {
            return "";
        }
        String trimmed = storeContext.trim();
        if (trimmed.isEmpty() || "/".equals(trimmed)) {
            return "";
        }
        if (trimmed.startsWith("user:")) {
            return trimmed;
        }
        String normalized = normalizeItemFullName(trimmed);
        return normalized != null ? normalized : "";
    }

    @NonNull
    static String storeContextOf(@CheckForNull ModelObject context) {
        if (context == null || context instanceof Jenkins) {
            return "";
        }
        if (context instanceof Item item) {
            return normalizeStoreContext(item.getFullName());
        }
        if (context instanceof ItemGroup<?> group) {
            return normalizeStoreContext(group.getFullName());
        }
        if (context instanceof User user) {
            return "user:" + user.getId();
        }
        return normalizeStoreContext(context.getDisplayName());
    }

    @NonNull
    static String formatStoreDisplayName(@NonNull String providerClassName, @NonNull String storeContext) {
        String providerLabel = resolveProviderDisplayName(providerClassName);
        if (storeContext.isEmpty()) {
            return Messages.CredentialsApproval_StoreGlobal(providerLabel);
        }
        if (storeContext.startsWith("user:")) {
            String userId = storeContext.substring("user:".length());
            return Messages.CredentialsApproval_StoreUser(userId, providerLabel);
        }
        return Messages.CredentialsApproval_StoreContext(storeContext, providerLabel);
    }

    @NonNull
    private static String resolveProviderDisplayName(@NonNull String providerClassName) {
        if (DEFAULT_PROVIDER.equals(providerClassName)) {
            return Messages.CredentialsApproval_ProviderSystem();
        }
        if (UserCredentialsProvider.class.getName().equals(providerClassName)) {
            return Messages.CredentialsApproval_ProviderUser();
        }
        if (Jenkins.getInstanceOrNull() != null) {
            for (CredentialsProvider p : CredentialsProvider.all()) {
                if (p.getClass().getName().equals(providerClassName)) {
                    String displayName = p.getDisplayName();
                    if (displayName != null && !displayName.isBlank()) {
                        return displayName;
                    }
                    break;
                }
            }
        }
        int lastDot = providerClassName.lastIndexOf('.');
        String simple = lastDot >= 0 ? providerClassName.substring(lastDot + 1) : providerClassName;
        int dollar = simple.indexOf('$');
        if (dollar > 0) {
            simple = simple.substring(0, dollar);
        }
        return simple.replaceAll("(CredentialsProvider|ProviderImpl|Provider)$", "").trim();
    }

    private static void validateProviderExists(@NonNull String providerClassName) {
        if (Jenkins.getInstanceOrNull() == null) {
            return;
        }
        for (CredentialsProvider p : CredentialsProvider.all()) {
            if (p.getClass().getName().equals(providerClassName)) {
                return;
            }
        }
        throw new IllegalArgumentException("Unknown credentials provider: " + providerClassName);
    }

    @CheckForNull
    private static CredentialsProvider findProvider(@NonNull String providerClassName) {
        if (Jenkins.getInstanceOrNull() == null) {
            return null;
        }
        for (CredentialsProvider p : CredentialsProvider.all()) {
            if (p.getClass().getName().equals(providerClassName)) {
                return p;
            }
        }
        return null;
    }

    @SuppressWarnings("try")
    static boolean credentialExistsInStore(@NonNull String providerClassName,
                                           @NonNull String storeContext,
                                           @NonNull String credentialId) {
        Jenkins jenkins = Jenkins.getInstanceOrNull();
        if (jenkins == null) {
            return false;
        }
        CredentialsProvider provider = findProvider(providerClassName);
        if (provider == null) {
            return false;
        }
        String normStore = normalizeStoreContext(storeContext);
        try (ACLContext ignored = ACL.as2(ACL.SYSTEM2)) {
            if (normStore.startsWith("user:") && provider instanceof UserCredentialsProvider) {
                User user = User.getById(normStore.substring("user:".length()), false);
                return user != null && UserCredentialsProvider.getLiveCredentialIds(user).contains(credentialId);
            }
            ModelObject owner = resolveStoreOwner(jenkins, normStore);
            if (owner != null) {
                CredentialsStore store = provider.getStore(owner);
                if (store != null && store.getContext() == owner) {
                    return storeContainsIdDirect(store, credentialId);
                }
            }
            if (normStore.isEmpty() && provider.getStore(jenkins) == null) {
                // Storeless external provider
                List<IdCredentials> external = provider.getCredentialsInItemGroup(
                        IdCredentials.class, jenkins, ACL.SYSTEM2, List.of());
                for (IdCredentials c : external) {
                    if (credentialId.equals(c.getId())) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    @CheckForNull
    private static ModelObject resolveStoreOwner(@NonNull Jenkins jenkins, @NonNull String normStore) {
        if (normStore.isEmpty()) {
            return jenkins;
        }
        if (normStore.startsWith("user:")) {
            return User.getById(normStore.substring("user:".length()), false);
        }
        return jenkins.getItemByFullName(normStore);
    }

    @SuppressWarnings("try")
    private static boolean storeContainsCredentialId(@NonNull CredentialsProvider provider,
                                                     @NonNull ModelObject owner,
                                                     @NonNull String credentialId) {
        try (ACLContext ignored = ACL.as2(ACL.SYSTEM2)) {
            if (provider instanceof UserCredentialsProvider && owner instanceof User user) {
                return UserCredentialsProvider.getLiveCredentialIds(user).contains(credentialId);
            }
            CredentialsStore store = provider.getStore(owner);
            if (store != null && store.getContext() == owner) {
                return storeContainsIdDirect(store, credentialId);
            }
            return false;
        }
    }

    private static boolean storeContainsIdDirect(@NonNull CredentialsStore store, @NonNull String credentialId) {
        for (Domain domain : store.getDomains()) {
            for (Credentials c : store.getCredentials(domain)) {
                if (c instanceof IdCredentials id && credentialId.equals(id.getId())) {
                    return true;
                }
            }
        }
        return false;
    }

    @SuppressWarnings("try")
    private static Set<String> collectLiveIds(@NonNull CredentialsStore store) {
        Set<String> ids = new HashSet<>();
        try (ACLContext ignored = ACL.as2(ACL.SYSTEM2)) {
            for (Domain domain : store.getDomains()) {
                for (Credentials c : store.getCredentials(domain)) {
                    if (c instanceof IdCredentials id) {
                        String normId = normalizeCredentialId(id.getId());
                        if (normId != null) {
                            ids.add(normId);
                        }
                    }
                }
            }
        }
        return ids;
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

    @NonNull
    static String encodeCredentialKey(@NonNull String provider,
                                      @NonNull String storeContext,
                                      @NonNull String credentialId) {
        return URLEncoder.encode(provider, StandardCharsets.UTF_8)
                + "|" + URLEncoder.encode(storeContext, StandardCharsets.UTF_8)
                + "|" + URLEncoder.encode(credentialId, StandardCharsets.UTF_8);
    }

    @CheckForNull
    static RestrictionKey decodeCredentialKey(@CheckForNull String encoded) {
        if (encoded == null || encoded.isBlank()) {
            return null;
        }
        String[] parts = encoded.split("\\|", -1);
        if (parts.length != 3) {
            return null;
        }
        try {
            String provider = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
            String storeContext = URLDecoder.decode(parts[1], StandardCharsets.UTF_8);
            String credentialId = URLDecoder.decode(parts[2], StandardCharsets.UTF_8);
            String normCredId = normalizeCredentialId(credentialId);
            if (normCredId == null) {
                return null;
            }
            return new RestrictionKey(normalizeProvider(provider), normalizeStoreContext(storeContext), normCredId);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Captures the first blocked restricted credential encountered while resolving a build lookup
     * so {@link CredentialsProvider#findCredentialById} can throw
     * {@link CredentialApprovalRequiredException} and attach
     * {@link CredentialApprovalRequiredAction} to the {@link hudson.model.Run}.
     */
    static final class BlockedTracker {
        private boolean blocked;
        private String provider;
        private String storeContext;
        private String credentialId;
        private String approvalPath;
        private boolean inheritParentApprovals;

        void record(@NonNull String provider,
                    @NonNull String storeContext,
                    @NonNull String credentialId,
                    @NonNull String approvalPath,
                    boolean inheritParentApprovals) {
            if (!blocked) {
                this.blocked = true;
                this.provider = provider;
                this.storeContext = storeContext;
                this.credentialId = credentialId;
                this.approvalPath = approvalPath;
                this.inheritParentApprovals = inheritParentApprovals;
            }
        }

        boolean isBlocked() {
            return blocked;
        }

        String getProvider() {
            return provider;
        }

        String getStoreContext() {
            return storeContext;
        }

        String getCredentialId() {
            return credentialId;
        }

        String getApprovalPath() {
            return approvalPath;
        }

        boolean isInheritParentApprovals() {
            return inheritParentApprovals;
        }
    }

    /**
     * Per-lookup evaluation context that resolves {@link CredentialsApprovalConfiguration},
     * snapshots both declarative and runtime states, and computes the target item approval scope
     * at most once per lookup call. Never consults the current Stapler HTTP request.
     */
    static final class LookupContext {

        static final LookupContext NO_RESTRICTIONS =
                new LookupContext(null, DeclarativeState.EMPTY, CredentialsApprovalState.Snapshot.EMPTY,
                        null, null, null, false);

        @CheckForNull
        private final CredentialsApprovalState runtimeState;
        @NonNull
        private final DeclarativeState declarativeState;
        @NonNull
        private final CredentialsApprovalState.Snapshot runtimeSnapshot;
        @CheckForNull
        private final Object rawContext;
        @CheckForNull
        private final String approvalPath;
        private final boolean inheritParentApprovals;
        private final boolean failClosed;

        private LookupContext(@CheckForNull CredentialsApprovalState runtimeState,
                              @NonNull DeclarativeState declarativeState,
                              @NonNull CredentialsApprovalState.Snapshot runtimeSnapshot,
                              @CheckForNull Object rawContext,
                              @CheckForNull String approvalPath,
                              @CheckForNull Boolean inheritParentApprovals,
                              boolean failClosed) {
            this.runtimeState = runtimeState;
            this.declarativeState = declarativeState;
            this.runtimeSnapshot = runtimeSnapshot;
            this.rawContext = rawContext;
            this.approvalPath = approvalPath;
            this.inheritParentApprovals = inheritParentApprovals == null || inheritParentApprovals;
            this.failClosed = failClosed;
        }

        @NonNull
        static LookupContext forContext(@CheckForNull Object context) {
            CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
            if (config == null) {
                return NO_RESTRICTIONS;
            }
            if (config.loadFailed) {
                return new LookupContext(config.runtimeState, config.declarativeState,
                        config.runtimeState.getSnapshot(), context, null, Boolean.TRUE, true);
            }
            DeclarativeState decl = config.declarativeState;
            if (!decl.hasRestrictions()) {
                return NO_RESTRICTIONS;
            }
            Item targetItem = resolveEffectiveItem(context);
            if (targetItem != null) {
                CredentialsApprovalScope.Scope scope = CredentialsApprovalScope.resolveFor(targetItem);
                return new LookupContext(config.runtimeState, decl, config.runtimeState.getSnapshot(),
                        context, scope.getApprovalPath(), scope.isInheritParentApprovals(), false);
            }
            return new LookupContext(config.runtimeState, decl, config.runtimeState.getSnapshot(),
                    context, null, Boolean.TRUE, false);
        }

        /**
         * Returns the explicit {@link Item} context, or {@code null} when the caller passed an
         * {@link ItemGroup} (including {@link Jenkins}) or {@code null}. Deliberately never
         * consults the active Stapler HTTP request so authorization is identical at build time
         * and inside any web request.
         */
        @CheckForNull
        private static Item resolveEffectiveItem(@CheckForNull Object context) {
            return context instanceof Item item ? item : null;
        }

        boolean hasRestrictions() {
            return failClosed || declarativeState.hasRestrictions();
        }

        boolean isAllowed(@NonNull CredentialsProvider provider,
                          @NonNull Credentials credentials,
                          @CheckForNull Authentication authentication,
                          boolean recordPending,
                          @CheckForNull BlockedTracker blockedTracker) {
            if (failClosed) {
                return false;
            }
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
            String providerClassName = provider.getClass().getName();
            if (!declarativeState.byProviderAndId.contains(new ProviderIdKey(providerClassName, normCredId))) {
                return true;
            }
            String storeContext = resolveStoreContext(provider, credentials, normCredId, rawContext, authentication);
            return checkKey(providerClassName, storeContext, normCredId, recordPending, blockedTracker);
        }

        boolean isAllowedInStore(@NonNull CredentialsProvider provider,
                                 @NonNull String storeContext,
                                 @NonNull Credentials credentials) {
            if (failClosed) {
                return false;
            }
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
            return checkKey(provider.getClass().getName(), normalizeStoreContext(storeContext), normCredId, false, null);
        }

        private boolean checkKey(@NonNull String providerClassName,
                                 @NonNull String storeContext,
                                 @NonNull String normCredId,
                                 boolean recordPending,
                                 @CheckForNull BlockedTracker blockedTracker) {
            RestrictionKey key = new RestrictionKey(providerClassName, storeContext, normCredId);
            List<String> preApprovedPaths = declarativeState.restrictionIndex.get(key);
            if (preApprovedPaths == null) {
                return true;
            }
            if (approvalPath == null) {
                return false;
            }
            if (matchesPathList(preApprovedPaths, approvalPath, inheritParentApprovals)
                    || runtimeSnapshot.isApproved(key, approvalPath, inheritParentApprovals)) {
                return true;
            }
            if (blockedTracker != null) {
                blockedTracker.record(providerClassName, storeContext, normCredId, approvalPath, inheritParentApprovals);
            } else if (recordPending && runtimeState != null) {
                runtimeState.recordPendingIfAbsent(
                        providerClassName, storeContext, normCredId, approvalPath, inheritParentApprovals,
                        null, null, null);
            }
            return false;
        }

        @SuppressWarnings("try")
        @NonNull
        private static String resolveStoreContext(@NonNull CredentialsProvider provider,
                                                  @NonNull Credentials credentials,
                                                  @NonNull String credentialId,
                                                  @CheckForNull Object context,
                                                  @CheckForNull Authentication authentication) {
            if (Boolean.TRUE.equals(RESOLVING_STORE_CONTEXT.get())) {
                return "";
            }
            RESOLVING_STORE_CONTEXT.set(Boolean.TRUE);
            try (ACLContext ignored = ACL.as2(ACL.SYSTEM2)) {
                if (provider instanceof UserCredentialsProvider) {
                    if (authentication != null) {
                        User user = User.getById(authentication.getName(), false);
                        if (user != null && UserCredentialsProvider.getLiveCredentialIds(user).contains(credentialId)) {
                            return "user:" + user.getId();
                        }
                    }
                    if (context instanceof User user && UserCredentialsProvider.getLiveCredentialIds(user).contains(credentialId)) {
                        return "user:" + user.getId();
                    }
                    return "";
                }

                List<ModelObject> chain = new ArrayList<>();
                ModelObject node = context instanceof ModelObject mo ? mo : Jenkins.getInstanceOrNull();
                while (node != null) {
                    chain.add(node);
                    if (node instanceof Item item) {
                        node = item.getParent();
                    } else if (!(node instanceof Jenkins)) {
                        node = Jenkins.getInstanceOrNull();
                    } else {
                        break;
                    }
                }

                // Pass 1: exact object identity match (handles duplicate IDs across parent/child stores unambiguously)
                String idMatchContext = null;
                for (ModelObject candidate : chain) {
                    CredentialsStore store = provider.getStore(candidate);
                    if (store == null || store.getContext() != candidate) {
                        continue;
                    }
                    for (Domain domain : store.getDomains()) {
                        for (Credentials stored : store.getCredentials(domain)) {
                            if (stored == credentials) {
                                return storeContextOf(candidate);
                            }
                            if (idMatchContext == null
                                    && stored instanceof IdCredentials id
                                    && credentialId.equals(normalizeCredentialId(id.getId()))) {
                                idMatchContext = storeContextOf(candidate);
                            }
                        }
                    }
                }
                return idMatchContext != null ? idMatchContext : "";
            } finally {
                RESOLVING_STORE_CONTEXT.set(Boolean.FALSE);
            }
        }
    }

    record RestrictionKey(@NonNull String provider, @NonNull String storeContext, @NonNull String credentialId) {}

    record ProviderIdKey(@NonNull String provider, @NonNull String credentialId) {}

    private static final class DeclarativeState {
        static final DeclarativeState EMPTY = new DeclarativeState(List.of(), Map.of(), Set.of(), Set.of());

        final List<CredentialRestriction> restrictions;
        final Map<RestrictionKey, List<String>> restrictionIndex;
        final Set<ProviderIdKey> byProviderAndId;
        final Set<String> restrictedStoreContexts;

        private DeclarativeState(List<CredentialRestriction> restrictions,
                                 Map<RestrictionKey, List<String>> restrictionIndex,
                                 Set<ProviderIdKey> byProviderAndId,
                                 Set<String> restrictedStoreContexts) {
            this.restrictions = restrictions;
            this.restrictionIndex = restrictionIndex;
            this.byProviderAndId = byProviderAndId;
            this.restrictedStoreContexts = restrictedStoreContexts;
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
                String normStore = normalizeStoreContext(r.getStoreContext());
                RestrictionKey key = new RestrictionKey(normProvider, normStore, normCredId);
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
            Set<ProviderIdKey> providerIds = new HashSet<>(merged.size() * 2);
            Set<String> storeContexts = new HashSet<>();
            for (Map.Entry<RestrictionKey, LinkedHashSet<String>> entry : merged.entrySet()) {
                RestrictionKey key = entry.getKey();
                List<String> paths = List.copyOf(entry.getValue());
                List<ApprovedItem> approvedItems = paths.stream().map(ApprovedItem::new).toList();
                normRestrictions.add(new CredentialRestriction(
                        key.provider(), key.storeContext(), key.credentialId(), approvedItems));
                index.put(key, paths);
                providerIds.add(new ProviderIdKey(key.provider(), key.credentialId()));
                storeContexts.add(key.storeContext());
            }
            return new DeclarativeState(
                    Collections.unmodifiableList(normRestrictions),
                    Collections.unmodifiableMap(index),
                    Collections.unmodifiableSet(providerIds),
                    Collections.unmodifiableSet(storeContexts));
        }
    }

    /**
     * A restricted credential entry bound to a specific {@link CredentialsProvider} store instance
     * ({@code provider + storeContext + credentialId}) and its declaratively pre-approved
     * items/folders.
     */
    @Restricted(Beta.class)
    public static final class CredentialRestriction implements Describable<CredentialRestriction> {

        private final String credentialId;
        private String provider = DEFAULT_PROVIDER;
        private String storeContext = "";
        private List<ApprovedItem> approvedItems = List.of();

        @DataBoundConstructor
        public CredentialRestriction(@NonNull String credentialId) {
            this.credentialId = credentialId != null ? credentialId.trim() : "";
        }

        public CredentialRestriction(@CheckForNull String provider,
                                     @CheckForNull String storeContext,
                                     @NonNull String credentialId,
                                     @CheckForNull List<ApprovedItem> approvedItems) {
            this(credentialId);
            setProvider(provider);
            setStoreContext(storeContext);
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
        public String getStoreContext() {
            return normalizeStoreContext(storeContext);
        }

        @DataBoundSetter
        public void setStoreContext(@CheckForNull String storeContext) {
            this.storeContext = normalizeStoreContext(storeContext);
        }

        @Restricted(NoExternalUse.class)
        @NonNull
        public String getCredentialKey() {
            return encodeCredentialKey(getProvider(), getStoreContext(), getCredentialId());
        }

        @Restricted(NoExternalUse.class)
        @NonNull
        public String getStoreDisplayName() {
            return formatStoreDisplayName(getProvider(), getStoreContext());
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
                    && Objects.equals(getStoreContext(), that.getStoreContext())
                    && Objects.equals(getCredentialId(), that.getCredentialId())
                    && Objects.equals(getApprovedItems(), that.getApprovedItems());
        }

        @Override
        public int hashCode() {
            return Objects.hash(getProvider(), getStoreContext(), getCredentialId(), getApprovedItems());
        }

        @Extension
        @Symbol("credentialRestriction")
        public static class DescriptorImpl extends Descriptor<CredentialRestriction> {

            @NonNull
            @Override
            public String getDisplayName() {
                return Messages.CredentialsApprovalConfiguration_RestrictionDisplayName();
            }

            @Override
            public CredentialRestriction newInstance(@CheckForNull StaplerRequest2 req, @NonNull JSONObject formData)
                    throws FormException {
                String provider;
                String storeContext;
                String credentialId;
                if (formData.has("credentialKey")) {
                    String encoded = formData.optString("credentialKey", "");
                    RestrictionKey decoded = decodeCredentialKey(encoded);
                    if (decoded == null) {
                        throw new FormException("Please select a valid existing credential", "credentialKey");
                    }
                    provider = decoded.provider();
                    storeContext = decoded.storeContext();
                    credentialId = decoded.credentialId();
                } else {
                    provider = normalizeProvider(formData.optString("provider", DEFAULT_PROVIDER));
                    storeContext = normalizeStoreContext(formData.optString("storeContext", ""));
                    credentialId = normalizeCredentialId(formData.optString("credentialId", ""));
                    if (credentialId == null) {
                        throw new FormException("Credential ID must not be blank", "credentialId");
                    }
                }
                if (findProvider(provider) == null) {
                    throw new FormException("Unknown credentials provider: " + provider, "credentialKey");
                }
                if (!credentialExistsInStore(provider, storeContext, credentialId)) {
                    throw new FormException(
                            "Credential '" + credentialId + "' does not exist in "
                                    + formatStoreDisplayName(provider, storeContext),
                            "credentialKey");
                }
                List<ApprovedItem> approved = new ArrayList<>();
                if (req != null && formData.has("approvedItems")) {
                    Object rawItems = formData.get("approvedItems");
                    if (rawItems != null && !(rawItems instanceof JSONNull)) {
                        for (ApprovedItem item : req.bindJSONToList(ApprovedItem.class, rawItems)) {
                            if (item != null && !item.getFullName().isEmpty()) {
                                approved.add(item);
                            }
                        }
                    }
                }
                return new CredentialRestriction(provider, storeContext, credentialId, approved);
            }

            /**
             * Populates the credential selection dropdown with existing credentials across Jenkins
             * and folder stores using human-readable labels (never raw Java class names).
             */
            @Restricted(NoExternalUse.class)
            @SuppressWarnings("try")
            public ListBoxModel doFillCredentialKeyItems(@QueryParameter String credentialKey) {
                Jenkins jenkins = Jenkins.get();
                jenkins.checkPermission(Jenkins.SYSTEM_READ);
                ListBoxModel model = new ListBoxModel();
                Set<String> seenKeys = new HashSet<>();

                if (jenkins.hasPermission(Jenkins.ADMINISTER)) {
                    try (ACLContext ignored = ACL.as2(ACL.SYSTEM2)) {
                        addStoreOptions(jenkins, model, seenKeys);
                        for (Item item : jenkins.getAllItems(Item.class)) {
                            addStoreOptions(item, model, seenKeys);
                        }
                        // Also include storeless external providers registered on Jenkins
                        for (CredentialsProvider p : CredentialsProvider.all()) {
                            if (p.getStore(jenkins) != null) {
                                continue;
                            }
                            String pName = p.getClass().getName();
                            for (IdCredentials c : p.getCredentialsInItemGroup(IdCredentials.class, jenkins, ACL.SYSTEM2, List.of())) {
                                String credId = normalizeCredentialId(c.getId());
                                if (credId == null) {
                                    continue;
                                }
                                String key = encodeCredentialKey(pName, "", credId);
                                if (seenKeys.add(key)) {
                                    String label = credId + " — " + formatStoreDisplayName(pName, "");
                                    model.add(label, key);
                                }
                            }
                        }
                    }
                }

                // Preserve existing configured entry even if its credential is temporarily unavailable
                // or viewer only holds SYSTEM_READ without ADMINISTER.
                if (credentialKey != null && !credentialKey.isBlank() && !seenKeys.contains(credentialKey)) {
                    RestrictionKey decoded = decodeCredentialKey(credentialKey);
                    String label = decoded != null
                            ? decoded.credentialId() + " — " + formatStoreDisplayName(decoded.provider(), decoded.storeContext())
                            : credentialKey;
                    model.add(0, new ListBoxModel.Option(label, credentialKey));
                }
                return model;
            }

            private static void addStoreOptions(@NonNull ModelObject owner,
                                                @NonNull ListBoxModel model,
                                                @NonNull Set<String> seenKeys) {
                String storeCtx = storeContextOf(owner);
                for (CredentialsProvider p : CredentialsProvider.all()) {
                    CredentialsStore store = p.getStore(owner);
                    if (store == null || store.getContext() != owner) {
                        continue;
                    }
                    String pName = p.getClass().getName();
                    for (Domain domain : store.getDomains()) {
                        for (Credentials c : store.getCredentials(domain)) {
                            if (c instanceof IdCredentials id) {
                                String credId = normalizeCredentialId(id.getId());
                                if (credId == null) {
                                    continue;
                                }
                                String key = encodeCredentialKey(pName, storeCtx, credId);
                                if (seenKeys.add(key)) {
                                    String label = credId + " — " + formatStoreDisplayName(pName, storeCtx);
                                    model.add(label, key);
                                }
                            }
                        }
                    }
                }
            }

            @Restricted(NoExternalUse.class)
            public FormValidation doCheckCredentialKey(@QueryParameter String value) {
                Jenkins.get().checkPermission(Jenkins.ADMINISTER);
                RestrictionKey key = decodeCredentialKey(value);
                if (key == null) {
                    return FormValidation.error("Please select an existing credential");
                }
                if (findProvider(key.provider()) == null) {
                    return FormValidation.error("Unknown credentials provider");
                }
                if (!credentialExistsInStore(key.provider(), key.storeContext(), key.credentialId())) {
                    return FormValidation.error(
                            "Credential '" + key.credentialId() + "' does not exist in "
                                    + formatStoreDisplayName(key.provider(), key.storeContext()));
                }
                return FormValidation.ok();
            }
        }
    }

    /**
     * An approved item or folder full name entry for a {@link CredentialRestriction}.
     */
    @Restricted(Beta.class)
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
                return Messages.CredentialsApprovalConfiguration_ApprovedItemDisplayName();
            }

            @Restricted(NoExternalUse.class)
            public FormValidation doCheckFullName(@QueryParameter String value) {
                Jenkins.get().checkPermission(Jenkins.ADMINISTER);
                String normalized = normalizeItemFullName(value);
                if (normalized == null) {
                    return FormValidation.error("Item or folder full name must not be blank");
                }
                if (Jenkins.get().getItemByFullName(normalized) == null) {
                    return FormValidation.warning("Item '" + normalized + "' does not currently exist");
                }
                return FormValidation.ok();
            }
        }
    }

    /**
     * A runtime approval entry persisted in {@code credentialsApproval.xml}, independent of JCasC.
     */
    @Restricted(Beta.class)
    public static final class RuntimeApproval {

        private final String provider;
        private final String storeContext;
        private final String credentialId;
        private final String itemFullName;
        private final long approvedAt;

        public RuntimeApproval(@NonNull String provider,
                               @CheckForNull String storeContext,
                               @NonNull String credentialId,
                               @NonNull String itemFullName,
                               long approvedAt) {
            this.provider = normalizeProvider(provider);
            this.storeContext = normalizeStoreContext(storeContext);
            this.credentialId = credentialId;
            this.itemFullName = itemFullName;
            this.approvedAt = approvedAt;
        }

        @NonNull
        public String getProvider() {
            return normalizeProvider(provider);
        }

        @NonNull
        public String getStoreContext() {
            return normalizeStoreContext(storeContext);
        }

        @NonNull
        public String getStoreDisplayName() {
            return formatStoreDisplayName(getProvider(), getStoreContext());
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
                    && Objects.equals(getStoreContext(), that.getStoreContext())
                    && Objects.equals(credentialId, that.credentialId)
                    && Objects.equals(itemFullName, that.itemFullName);
        }

        @Override
        public int hashCode() {
            return Objects.hash(getProvider(), getStoreContext(), credentialId, itemFullName);
        }
    }

    /**
     * A pending first-use approval request recorded when an unapproved item attempts to access a
     * restricted credential.
     */
    @Restricted(Beta.class)
    public static final class PendingApproval {

        private final String provider;
        private final String storeContext;
        private final String credentialId;
        private final String itemFullName;
        private final long requestedAt;
        @CheckForNull
        private final String requester;
        @CheckForNull
        private final String buildUrl;
        @CheckForNull
        private final String buildDisplayName;

        public PendingApproval(@NonNull String provider,
                               @CheckForNull String storeContext,
                               @NonNull String credentialId,
                               @NonNull String itemFullName,
                               long requestedAt,
                               @CheckForNull String requester,
                               @CheckForNull String buildUrl,
                               @CheckForNull String buildDisplayName) {
            this.provider = normalizeProvider(provider);
            this.storeContext = normalizeStoreContext(storeContext);
            this.credentialId = credentialId;
            this.itemFullName = itemFullName;
            this.requestedAt = requestedAt;
            this.requester = requester != null && !requester.isBlank() ? requester.trim() : null;
            this.buildUrl = buildUrl != null && !buildUrl.isBlank() ? buildUrl.trim() : null;
            this.buildDisplayName = buildDisplayName != null && !buildDisplayName.isBlank()
                    ? buildDisplayName.trim()
                    : null;
        }

        @NonNull
        public String getProvider() {
            return normalizeProvider(provider);
        }

        @NonNull
        public String getStoreContext() {
            return normalizeStoreContext(storeContext);
        }

        @NonNull
        public String getStoreDisplayName() {
            return formatStoreDisplayName(getProvider(), getStoreContext());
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

        @CheckForNull
        public String getRequester() {
            return requester;
        }

        @CheckForNull
        public String getBuildUrl() {
            return buildUrl;
        }

        @CheckForNull
        public String getBuildDisplayName() {
            return buildDisplayName;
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
                    && Objects.equals(getStoreContext(), that.getStoreContext())
                    && Objects.equals(credentialId, that.credentialId)
                    && Objects.equals(itemFullName, that.itemFullName);
        }

        @Override
        public int hashCode() {
            return Objects.hash(getProvider(), getStoreContext(), credentialId, itemFullName);
        }
    }

    /**
     * Synchronizes both declarative pre-approvals and runtime credential approvals/pending requests
     * when Jenkins items are renamed, moved, or deleted. Always uses the actual item full name so
     * deleting a branch job never deletes its parent multibranch project's approvals.
     */
    @Extension
    @Restricted(NoExternalUse.class)
    public static final class ItemLifecycleListener extends ItemListener {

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

    /**
     * Centralized store-level cleanup listener. Whenever a credentials store owner saves, compares
     * the live credential IDs across <strong>all</strong> domains in that store against restricted
     * / runtime / pending keys for that exact {@code (provider, storeContext)}.
     *
     * <p>Covers UI deletes, CLI deletes (System, Folder, User stores), JCasC replacements, domain
     * deletes, and third-party stores from one place, while naturally preserving restrictions
     * across domain moves and duplicate credential IDs in multiple domains.
     */
    @Extension
    @Restricted(NoExternalUse.class)
    public static final class StoreReconcileListener extends SaveableListener {

        @Override
        public void onChange(Saveable o, XmlFile file) {
            if (o == null
                    || o instanceof CredentialsApprovalConfiguration
                    || o instanceof CredentialsApprovalState
                    || isMoveInProgress()
                    || Boolean.TRUE.equals(RECONCILING.get())) {
                return;
            }
            Jenkins jenkins = Jenkins.getInstanceOrNull();
            if (jenkins == null || jenkins.getInitLevel() != hudson.init.InitMilestone.COMPLETED) {
                return;
            }
            CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
            if (config == null || !config.hasAnyRestrictionsOrApprovals()) {
                return;
            }
            RECONCILING.set(Boolean.TRUE);
            try {
                if (o instanceof SystemCredentialsProvider scp) {
                    if (config.hasEntriesForStoreContext("")) {
                        Set<String> liveIds = new HashSet<>();
                        for (List<Credentials> list : scp.getDomainCredentialsMap().values()) {
                            for (Credentials c : list) {
                                if (c instanceof IdCredentials id) {
                                    String normId = normalizeCredentialId(id.getId());
                                    if (normId != null) {
                                        liveIds.add(normId);
                                    }
                                }
                            }
                        }
                        config.reconcileStore(DEFAULT_PROVIDER, "", liveIds);
                    }
                } else if (o instanceof User user) {
                    String storeCtx = "user:" + user.getId();
                    if (config.hasEntriesForStoreContext(storeCtx)) {
                        config.reconcileStore(
                                UserCredentialsProvider.class.getName(),
                                storeCtx,
                                UserCredentialsProvider.getLiveCredentialIds(user));
                    }
                } else if (o instanceof CredentialsStore store) {
                    CredentialsProvider provider = store.getProvider();
                    if (provider != null) {
                        String storeCtx = storeContextOf(store.getContext());
                        if (config.hasEntriesForStoreContext(storeCtx)) {
                            config.reconcileStore(provider.getClass().getName(), storeCtx, collectLiveIds(store));
                        }
                    }
                } else if (o instanceof ModelObject mo) {
                    String storeCtx = storeContextOf(mo);
                    if (!config.hasEntriesForStoreContext(storeCtx)) {
                        return;
                    }
                    for (CredentialsProvider p : CredentialsProvider.all()) {
                        CredentialsStore store = p.getStore(mo);
                        if (store != null && store.getContext() == mo) {
                            config.reconcileStore(p.getClass().getName(), storeCtx, collectLiveIds(store));
                        }
                    }
                }
            } finally {
                RECONCILING.set(Boolean.FALSE);
            }
        }
    }

    static void reconcileSystemStore(@NonNull SystemCredentialsProvider scp) {
        if (isMoveInProgress() || Boolean.TRUE.equals(RECONCILING.get())) {
            return;
        }
        Jenkins jenkins = Jenkins.getInstanceOrNull();
        if (jenkins == null || jenkins.getInitLevel() != hudson.init.InitMilestone.COMPLETED) {
            return;
        }
        CredentialsApprovalConfiguration config = get();
        if (config == null || !config.hasEntriesForStoreContext("")) {
            return;
        }
        RECONCILING.set(Boolean.TRUE);
        try {
            Set<String> liveIds = new HashSet<>();
            for (List<Credentials> list : scp.getDomainCredentialsMap().values()) {
                for (Credentials c : list) {
                    if (c instanceof IdCredentials id) {
                        String normId = normalizeCredentialId(id.getId());
                        if (normId != null) {
                            liveIds.add(normId);
                        }
                    }
                }
            }
            config.reconcileStore(DEFAULT_PROVIDER, "", liveIds);
        } finally {
            RECONCILING.set(Boolean.FALSE);
        }
    }

    boolean hasEntriesForStoreContext(@NonNull String storeContext) {
        String normStore = normalizeStoreContext(storeContext);
        if (declarativeState.restrictedStoreContexts.contains(normStore)) {
            return true;
        }
        return runtimeState.hasStoreContext(normStore);
    }
}
