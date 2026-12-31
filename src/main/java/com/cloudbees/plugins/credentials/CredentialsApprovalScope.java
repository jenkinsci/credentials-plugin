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
import hudson.ExtensionList;
import hudson.ExtensionPoint;
import hudson.model.Item;
import java.util.Objects;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.Beta;

/**
 * Extension point allowing plugins such as {@code branch-api} to customize how an {@link Item}
 * maps to a credential-approval scope during lookup and pending-request evaluation.
 *
 * <p>By default, every {@link Item} resolves to its own {@link Item#getFullName()} and inherits
 * approvals granted to ancestor folders separated by exact {@code '/'} boundaries. Implementations
 * may override this for multibranch projects (for example, mapping trusted branches to the parent
 * project while isolating untrusted pull requests with {@code inheritParentApprovals = false}).
 *
 * <p>Lifecycle cleanup ({@code onLocationChanged} / {@code onDeleted}) always uses the actual
 * {@link Item#getFullName()} directly and never consults this extension point, ensuring that
 * deleting a branch job cannot delete its parent project's approvals.
 */
@Restricted(Beta.class)
public abstract class CredentialsApprovalScope implements ExtensionPoint {

    /**
     * Resolves the credential-approval scope for the supplied {@link Item}, or returns
     * {@code null} to defer to the next extension or the default scope.
     *
     * @param item the item requesting credential access.
     * @return the resolved {@link Scope}, or {@code null} if this implementation does not apply.
     */
    @CheckForNull
    public abstract Scope resolve(@NonNull Item item);

    /**
     * Resolves the effective {@link Scope} for an {@link Item}, falling back to
     * {@code new Scope(item.getFullName(), true)} when no extension overrides it.
     */
    @NonNull
    static Scope resolveFor(@NonNull Item item) {
        for (CredentialsApprovalScope resolver : ExtensionList.lookup(CredentialsApprovalScope.class)) {
            Scope scope = resolver.resolve(item);
            if (scope != null) {
                String normalized = CredentialsApprovalConfiguration.normalizeItemFullName(scope.getApprovalPath());
                if (normalized != null) {
                    return new Scope(normalized, scope.isInheritParentApprovals());
                }
            }
        }
        String fullName = CredentialsApprovalConfiguration.normalizeItemFullName(item.getFullName());
        return new Scope(fullName != null ? fullName : item.getFullName(), true);
    }

    /**
     * Immutable approval scope returned by {@link CredentialsApprovalScope#resolve(Item)}.
     */
    @Restricted(Beta.class)
    public static final class Scope {

        private final String approvalPath;
        private final boolean inheritParentApprovals;

        /**
         * Creates a scope with parent-folder approval inheritance enabled.
         *
         * @param approvalPath the item or project full name to evaluate approvals against.
         */
        public Scope(@NonNull String approvalPath) {
            this(approvalPath, true);
        }

        /**
         * Creates a scope with explicit control over parent-folder approval inheritance.
         *
         * @param approvalPath           the item or project full name to evaluate approvals against.
         * @param inheritParentApprovals {@code true} to allow matching ancestor folder approvals,
         *                               {@code false} to require an exact match on {@code approvalPath}.
         */
        public Scope(@NonNull String approvalPath, boolean inheritParentApprovals) {
            this.approvalPath = Objects.requireNonNull(approvalPath, "approvalPath");
            this.inheritParentApprovals = inheritParentApprovals;
        }

        /**
         * Returns the item or project full name used when checking and recording approvals.
         *
         * @return the approval path.
         */
        @NonNull
        public String getApprovalPath() {
            return approvalPath;
        }

        /**
         * Returns whether approvals granted to ancestor folders satisfy this scope.
         *
         * @return {@code true} if ancestor approvals are inherited; {@code false} for exact match only.
         */
        public boolean isInheritParentApprovals() {
            return inheritParentApprovals;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Scope that)) {
                return false;
            }
            return inheritParentApprovals == that.inheritParentApprovals
                    && Objects.equals(approvalPath, that.approvalPath);
        }

        @Override
        public int hashCode() {
            return Objects.hash(approvalPath, inheritParentApprovals);
        }
    }
}
