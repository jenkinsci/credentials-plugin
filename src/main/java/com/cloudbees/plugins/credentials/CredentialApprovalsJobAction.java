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
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.Action;
import hudson.model.Item;
import hudson.model.Job;
import hudson.util.HttpResponses;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import jenkins.model.Jenkins;
import jenkins.model.TransientActionFactory;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.HttpResponse;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.interceptor.RequirePOST;

/**
 * Job-level action surfacing restricted credentials approved for a {@link Job} and pending
 * first-use approval requests, allowing administrators to approve, reject, or revoke runtime
 * approvals directly on the job page.
 */
@Restricted(NoExternalUse.class)
public final class CredentialApprovalsJobAction implements Action {

    static final String URL_NAME = "credential-approvals";

    private final Job<?, ?> job;

    /**
     * Creates a job-level approval action for the specified job.
     *
     * @param job the target job.
     */
    public CredentialApprovalsJobAction(@NonNull Job<?, ?> job) {
        this.job = job;
    }

    /**
     * Returns the owning {@link Job}.
     *
     * @return the job.
     */
    @NonNull
    public Job<?, ?> getJob() {
        return job;
    }

    @Override
    @CheckForNull
    public String getIconFileName() {
        if (!job.hasPermission(Item.READ)) {
            return null;
        }
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        if (config == null || !config.hasAnyRestrictionsOrApprovals()) {
            return null;
        }
        if (getApprovedEntries().isEmpty() && getPendingEntries().isEmpty()) {
            return null;
        }
        return "symbol-credentials plugin-credentials";
    }

    @Override
    public String getDisplayName() {
        return Messages.CredentialsApprovalConfiguration_DisplayName();
    }

    @Override
    public String getUrlName() {
        return URL_NAME;
    }

    /**
     * Returns restricted credentials currently approved for this job (union of declarative
     * pre-approvals and runtime approvals).
     *
     * @return approved credential entries for this job.
     */
    @NonNull
    public List<ApprovedEntry> getApprovedEntries() {
        if (!job.hasPermission(Item.READ)) {
            return List.of();
        }
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        if (config == null) {
            return List.of();
        }
        return config.getApprovedEntriesForItem(job);
    }

    /**
     * Returns pending first-use approval requests targeting this job or its resolved approval scope.
     *
     * @return pending approval entries for this job.
     */
    @NonNull
    public List<PendingApproval> getPendingEntries() {
        if (!job.hasPermission(Item.READ)) {
            return List.of();
        }
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        if (config == null) {
            return List.of();
        }
        return config.getPendingApprovalsForItem(job);
    }

    /**
     * Approves a pending request for this job.
     *
     * @param provider     the provider class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the target item or scope full name.
     * @return HTTP 200 on success or 400 on invalid input.
     */
    @RequirePOST
    public HttpResponse doApprovePending(@QueryParameter String provider,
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
        config.approvePending(provider, normStore, normCredId, normItem);
        return HttpResponses.ok();
    }

    /**
     * Rejects a pending request for this job without granting access.
     *
     * @param provider     the provider class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the target item or scope full name.
     * @return HTTP 200 on success or 400 on invalid input.
     */
    @RequirePOST
    public HttpResponse doRejectPending(@QueryParameter String provider,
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

    /**
     * Revokes a runtime approval for this job.
     *
     * @param provider     the provider class name.
     * @param storeContext the store context identifier.
     * @param credentialId the credential ID.
     * @param itemFullName the approved item or scope full name.
     * @return HTTP 200 on success or 400 on invalid input.
     */
    @RequirePOST
    public HttpResponse doRevokeApproval(@QueryParameter String provider,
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
        config.revoke(provider, normStore, normCredId, normItem);
        return HttpResponses.ok();
    }

    /**
     * View row describing a restricted credential approved for a job.
     */
    public static final class ApprovedEntry {

        private final String provider;
        private final String storeContext;
        private final String credentialId;
        private final String matchedPath;
        private final String source;
        private final boolean revocable;

        ApprovedEntry(@NonNull String provider,
                      @NonNull String storeContext,
                      @NonNull String credentialId,
                      @NonNull String matchedPath,
                      @NonNull String source,
                      boolean revocable) {
            this.provider = provider;
            this.storeContext = storeContext;
            this.credentialId = credentialId;
            this.matchedPath = matchedPath;
            this.source = source;
            this.revocable = revocable;
        }

        @NonNull
        public String getProvider() {
            return provider;
        }

        @NonNull
        public String getStoreContext() {
            return storeContext;
        }

        @NonNull
        public String getStoreDisplayName() {
            return CredentialsApprovalConfiguration.formatStoreDisplayName(provider, storeContext);
        }

        @NonNull
        public String getCredentialId() {
            return credentialId;
        }

        @NonNull
        public String getMatchedPath() {
            return matchedPath;
        }

        @NonNull
        public String getSource() {
            return source;
        }

        public boolean isRevocable() {
            return revocable;
        }
    }

    /**
     * Registers {@link CredentialApprovalsJobAction} on every {@link Job}.
     */
    @Extension
    @SuppressWarnings("rawtypes")
    public static final class Factory extends TransientActionFactory<Job> {

        @Override
        public Class<Job> type() {
            return Job.class;
        }

        @NonNull
        @Override
        public Collection<? extends Action> createFor(@NonNull Job target) {
            return Collections.singleton(new CredentialApprovalsJobAction(target));
        }
    }
}
