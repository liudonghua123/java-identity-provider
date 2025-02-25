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

package net.shibboleth.idp.authn.impl;

import java.util.Set;
import java.util.function.Predicate;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import javax.security.auth.Subject;

import org.opensaml.profile.action.EventIds;
import org.opensaml.profile.context.ProfileRequestContext;

import net.shibboleth.idp.authn.AbstractSubjectCanonicalizer;
import net.shibboleth.idp.authn.AuthnEventIds;
import net.shibboleth.idp.authn.SubjectCanonicalizationException;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.idp.authn.principal.UsernamePrincipal;

/**
 * An action that operates on a {@link SubjectCanonicalizationContext} child of the current
 * {@link ProfileRequestContext}, and transforms the input {@link javax.security.auth.Subject}
 * into a principal name by searching for one and only one {@link UsernamePrincipal} custom principal.
 * 
 * @event {@link org.opensaml.profile.action.EventIds#PROCEED_EVENT_ID}
 * @event {@link AuthnEventIds#INVALID_SUBJECT}
 * @pre <pre>ProfileRequestContext.getSubcontext(SubjectCanonicalizationContext.class, false) != null</pre>
 * @post <pre>SubjectCanonicalizationContext.getPrincipalName() != null
 *  || SubjectCanonicalizationContext.getException() != null</pre>
 */
public class SimpleSubjectCanonicalization extends AbstractSubjectCanonicalizer {
    
    /** {@inheritDoc} */
    @Nonnull public String doApply(@Nonnull final SubjectCanonicalizationContext c14nContext) {

        final UsernamePrincipal usernamePrincipal = getUsernamePrincipal(c14nContext);
        if (usernamePrincipal == null) {
            return AuthnEventIds.INVALID_SUBJECT;
        }
        
        c14nContext.setPrincipalName(applyTransforms(usernamePrincipal.getName()));
        return EventIds.PROCEED_EVENT_ID;
    }
    
    /**
     * Helper method that returns the first and only {@link UsernamePrincipal}, returning null
     * otherwise.
     * 
     * @param c14nContext input context
     * 
     * @return the only matching principal or null
     */
    @Nullable private static UsernamePrincipal getUsernamePrincipal(
            @Nonnull final SubjectCanonicalizationContext c14nContext) {
        
        final Subject subject = c14nContext.getSubject();
        if (subject != null) {
            final Set<UsernamePrincipal> prins = subject.getPrincipals(UsernamePrincipal.class);
            if (prins == null || prins.isEmpty()) {
                c14nContext.setException(new SubjectCanonicalizationException("No UsernamePrincipals were found"));
            } else if (prins.size() > 1) {
                c14nContext.setException(
                        new SubjectCanonicalizationException("Multiple UsernamePrincipals were found"));
            } else {
                return prins.iterator().next();
            }
        }
        
        return null;
    }
     
    /** A predicate that determines if this action can run or not. */
    public static class ActivationCondition implements Predicate<ProfileRequestContext> {

        /** {@inheritDoc} */
        public boolean test(@Nullable final ProfileRequestContext input) {
            
            if (input != null) {
                final SubjectCanonicalizationContext c14nContext =
                        input.getSubcontext(SubjectCanonicalizationContext.class);
                if (c14nContext != null) {
                    return getUsernamePrincipal(c14nContext) != null;
                }
            }
            
            return false;
        }
    }

}