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

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.model.Run;
import hudson.util.HttpResponses;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import jenkins.model.Jenkins;
import jenkins.model.RunAction2;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.Beta;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.HttpResponse;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.interceptor.RequirePOST;

/**
 * {@link RunAction2} attached to a {@link Run} when one or more restricted credentials were
 * blocked pending administrator approval.
 */
@Restricted(Beta.class)
public final class CredentialApprovalRequiredAction implements RunAction2 {

    private final List<BlockedEntry> blockedCredentials = new ArrayList<>();
    private transient Run<?, ?> run;

    /**
     * Creates a new action attached to the given {@link Run}.
     */
    public CredentialApprovalRequiredAction() {
        // populated via recordBlocked(...)
    }

    @Override
    public void onAttached(Run<?, ?> r) {
        this.run = r;
    }

    @Override
    public void onLoad(Run<?, ?> r) {
        this.run = r;
    }

    @CheckForNull
    public Run<?, ?> getRun() {
        return run;
    }

    @Override
    public String getIconFileName() {
        return "symbol-credentials plugin-credentials";
    }

    @Override
    public String getDisplayName() {
        return Messages.CredentialApprovalRequiredAction_DisplayName();
    }

    @Override
    public String getUrlName() {
        return "credential-approval";
    }

    /**
     * Returns an unmodifiable snapshot of credentials blocked during this build.
     *
     * @return the blocked entries.
     */
    @NonNull
    public synchronized List<BlockedEntry> getBlockedCredentials() {
        return Collections.unmodifiableList(new ArrayList<>(blockedCredentials));
    }

    /**
     * Returns the relative URL to the parent job's Credential Approvals page.
     *
     * @return the approval page URL relative to the Jenkins root, or {@code null}.
     */
    @CheckForNull
    public String getApprovalPageUrl() {
        if (run == null) {
            return null;
        }
        return run.getParent().getUrl() + CredentialApprovalsJobAction.URL_NAME + "/";
    }

    /**
     * Returns {@code true} if the specified blocked entry is still unapproved.
     *
     * @param entry the blocked entry to check.
     * @return {@code true} if approval is still required.
     */
    public boolean isStillPending(@NonNull BlockedEntry entry) {
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        if (config == null) {
            return false;
        }
        return !config.isApproved(entry.getProvider(), entry.getStoreContext(),
                entry.getCredentialId(), entry.getItemFullName());
    }

    /**
     * Approves a blocked credential directly from the build page or action page.
     *
     * @param provider     the provider class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the item or scope full name.
     * @return HTTP 200 on success or 400 on invalid input.
     */
    @RequirePOST
    @Restricted(NoExternalUse.class)
    public HttpResponse doApprove(@QueryParameter String provider,
                                  @QueryParameter String storeContext,
                                  @QueryParameter String credentialId,
                                  @QueryParameter String itemFullName) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        if (config == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "CredentialsApprovalConfiguration is unavailable");
        }
        String normCredId = CredentialsApprovalConfiguration.normalizeCredentialId(credentialId);
        String normItem = CredentialsApprovalConfiguration.normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_BAD_REQUEST,
                    "credentialId and itemFullName must be non-empty");
        }
        String normStore = CredentialsApprovalConfiguration.normalizeStoreContext(storeContext);
        if (!config.approvePending(provider, normStore, normCredId, normItem)) {
            config.approve(provider, normStore, normCredId, normItem);
        }
        return HttpResponses.ok();
    }

    /**
     * Rejects a pending approval request directly from the build page or action page.
     *
     * @param provider     the provider class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the item or scope full name.
     * @return HTTP 200 on success or 400 on invalid input.
     */
    @RequirePOST
    @Restricted(NoExternalUse.class)
    public HttpResponse doReject(@QueryParameter String provider,
                                 @QueryParameter String storeContext,
                                 @QueryParameter String credentialId,
                                 @QueryParameter String itemFullName) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        if (config == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "CredentialsApprovalConfiguration is unavailable");
        }
        String normCredId = CredentialsApprovalConfiguration.normalizeCredentialId(credentialId);
        String normItem = CredentialsApprovalConfiguration.normalizeItemFullName(itemFullName);
        if (normCredId == null || normItem == null) {
            return HttpResponses.errorWithoutStack(HttpServletResponse.SC_BAD_REQUEST,
                    "credentialId and itemFullName must be non-empty");
        }
        String normStore = CredentialsApprovalConfiguration.normalizeStoreContext(storeContext);
        config.rejectPending(provider, normStore, normCredId, normItem);
        return HttpResponses.ok();
    }

    synchronized boolean recordBlocked(@NonNull String provider,
                                       @NonNull String storeContext,
                                       @NonNull String credentialId,
                                       @NonNull String itemFullName,
                                       @CheckForNull String requester) {
        BlockedEntry entry = new BlockedEntry(
                provider, storeContext, credentialId, itemFullName, requester, System.currentTimeMillis());
        for (BlockedEntry existing : blockedCredentials) {
            if (existing.equals(entry)) {
                return false;
            }
        }
        blockedCredentials.add(entry);
        return true;
    }

    static void recordOnRun(@NonNull Run<?, ?> run,
                            @NonNull String provider,
                            @NonNull String storeContext,
                            @NonNull String credentialId,
                            @NonNull String itemFullName,
                            @CheckForNull String requester) {
        CredentialApprovalRequiredAction action = run.getAction(CredentialApprovalRequiredAction.class);
        boolean added = false;
        if (action == null) {
            action = new CredentialApprovalRequiredAction();
            run.addAction(action);
            added = true;
        }
        boolean entryAdded = action.recordBlocked(provider, storeContext, credentialId, itemFullName, requester);
        if (added || entryAdded) {
            try {
                run.save();
            } catch (IOException ignored) {
                // Best-effort persistence on the Run; pending request is already recorded in credentialsApproval.xml.
            }
        }
    }

    /**
     * Immutable record of a single credential blocked during a build.
     */
    @Restricted(Beta.class)
    public static final class BlockedEntry {

        private final String provider;
        private final String storeContext;
        private final String credentialId;
        private final String itemFullName;
        @CheckForNull
        private final String requester;
        private final long recordedAt;

        public BlockedEntry(@NonNull String provider,
                            @CheckForNull String storeContext,
                            @NonNull String credentialId,
                            @NonNull String itemFullName,
                            @CheckForNull String requester,
                            long recordedAt) {
            this.provider = CredentialsApprovalConfiguration.normalizeProvider(provider);
            this.storeContext = CredentialsApprovalConfiguration.normalizeStoreContext(storeContext);
            this.credentialId = credentialId;
            this.itemFullName = itemFullName;
            this.requester = requester != null && !requester.isBlank() ? requester.trim() : null;
            this.recordedAt = recordedAt;
        }

        @NonNull
        public String getProvider() {
            return CredentialsApprovalConfiguration.normalizeProvider(provider);
        }

        @NonNull
        public String getStoreContext() {
            return CredentialsApprovalConfiguration.normalizeStoreContext(storeContext);
        }

        @NonNull
        public String getStoreDisplayName() {
            return CredentialsApprovalConfiguration.formatStoreDisplayName(getProvider(), getStoreContext());
        }

        @NonNull
        public String getCredentialId() {
            return credentialId;
        }

        @NonNull
        public String getItemFullName() {
            return itemFullName;
        }

        @CheckForNull
        public String getRequester() {
            return requester;
        }

        public long getRecordedAt() {
            return recordedAt;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof BlockedEntry that)) {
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
}
