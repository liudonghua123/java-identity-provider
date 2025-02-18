/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package net.shibboleth.idp.authn.context.logic;

import java.security.Principal;
import java.util.Collection;
import java.util.Set;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import javax.security.auth.Subject;

import org.opensaml.profile.context.ProfileRequestContext;

import net.shibboleth.idp.authn.AuthenticationResult;
import net.shibboleth.shared.collection.CollectionSupport;

/**
 * Condition that checks for the presence of one or more {@link Principal} instances
 * in a {@link Subject} in any of the {@link AuthenticationResult} instances evaluated
 * by the parent class.
 * 
 * @since 5.2.0
 */
public class PrincipalInResultPredicate extends AbstractAuthenticationResultPredicate {

    /** Principals to check for. */
    @Nonnull private Set<Principal> principals;

    /** Constructor. */
    public PrincipalInResultPredicate() {
        principals = CollectionSupport.emptySet();
    }

    /**
     * Sets the principals to check for.
     * 
     * @param prins principals to check for
     */
    public void setPrincipals(@Nullable final Collection<Principal> prins) {
        if (prins != null) {
            principals = CollectionSupport.copyToSet(prins);
        } else {
            principals = CollectionSupport.emptySet();
        }
    }

    /**
     * Match returns true iff at least one of the candidates is found in this
     * result's {@link Subject}.
     * 
     * @param profileRequestContext profile request context
     * @param result result to evaluate
     * 
     * @return as above
     */
    protected boolean doMatch(@Nonnull final ProfileRequestContext profileRequestContext,
            @Nonnull final AuthenticationResult result) {
        
        final Set<Principal> contents = result.getSubject().getPrincipals();
        return principals.stream().anyMatch(p -> {
            return contents.contains(p);
        });
    }
    
}