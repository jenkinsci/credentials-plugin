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
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.Beta;

/**
 * Thrown by {@link CredentialsProvider#findCredentialById(String, Class, hudson.model.Run, java.util.List)}
 * when a matching credential exists but is restricted and has not been approved for the run's item.
 *
 * <p>Extends {@link CredentialsUnavailableException} so callers distinguishing unavailable
 * credentials from missing credentials do not report a misleading "Could not find credentials
 * entry" error.
 */
@Restricted(Beta.class)
public class CredentialApprovalRequiredException extends CredentialsUnavailableException {

    private static final long serialVersionUID = 1L;

    private final String credentialId;
    private final String itemFullName;
    @CheckForNull
    private final String approvalUrl;

    /**
     * Creates a new approval-required exception.
     *
     * @param credentialId the ID of the restricted credential.
     * @param itemFullName the full name of the item or scope requiring approval.
     * @param approvalUrl  optional URL pointing to the approval page for the job or build.
     */
    public CredentialApprovalRequiredException(@NonNull String credentialId,
                                               @NonNull String itemFullName,
                                               @CheckForNull String approvalUrl) {
        super(credentialId, buildMessage(credentialId, itemFullName, approvalUrl));
        this.credentialId = credentialId;
        this.itemFullName = itemFullName;
        this.approvalUrl = approvalUrl;
    }

    private static String buildMessage(@NonNull String credentialId,
                                       @NonNull String itemFullName,
                                       @CheckForNull String approvalUrl) {
        if (approvalUrl != null && !approvalUrl.isEmpty()) {
            return Messages.CredentialApprovalRequiredException_MessageWithUrl(
                    credentialId, itemFullName, approvalUrl);
        }
        return Messages.CredentialApprovalRequiredException_Message(credentialId, itemFullName);
    }

    /**
     * Returns the ID of the restricted credential that requires approval.
     *
     * @return the credential ID.
     */
    @NonNull
    public String getCredentialId() {
        return credentialId;
    }

    /**
     * Returns the full name of the item or scope requesting access.
     *
     * @return the item full name.
     */
    @NonNull
    public String getItemFullName() {
        return itemFullName;
    }

    /**
     * Returns the URL to the approval page, if available.
     *
     * @return the approval URL or {@code null}.
     */
    @CheckForNull
    public String getApprovalUrl() {
        return approvalUrl;
    }

    @Override
    public String getMessage() {
        return buildMessage(credentialId, itemFullName, approvalUrl);
    }
}
