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

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import javax.security.auth.Subject;

import org.opensaml.profile.action.EventIds;
import org.slf4j.Logger;

import net.shibboleth.idp.authn.AbstractSubjectCanonicalizer;
import net.shibboleth.idp.authn.SubjectCanonicalizer;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.idp.authn.principal.UsernamePrincipal;
import net.shibboleth.shared.primitive.LoggerFactory;

/**
 * A {@link SubjectCanonicalizer} that transforms the input {@link javax.security.auth.Subject}
 * into a principal name by searching for one and only one {@link UsernamePrincipal} custom principal.
 */
public class SimpleSubjectCanonicalization extends AbstractSubjectCanonicalizer {
    
    /** Class logger. */
    @Nonnull private final Logger log = LoggerFactory.getLogger(SimpleSubjectCanonicalization.class);
    
    /** {@inheritDoc} */
    @Nullable public String doApply(@Nonnull final SubjectCanonicalizationContext c14nContext) {

        final UsernamePrincipal usernamePrincipal = getUsernamePrincipal(c14nContext);
        if (usernamePrincipal == null) {
            return null;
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
    @Nullable private UsernamePrincipal getUsernamePrincipal(
            @Nonnull final SubjectCanonicalizationContext c14nContext) {
        
        final Subject subject = c14nContext.getSubject();
        if (subject != null) {
            final Set<UsernamePrincipal> prins = subject.getPrincipals(UsernamePrincipal.class);
            if (prins == null || prins.isEmpty()) {
                log.debug("{} No UsernamePrincipals were found", getLogPrefix());
            } else if (prins.size() > 1) {
                log.debug("{} Multiple UsernamePrincipals were found", getLogPrefix());
            } else {
                return prins.iterator().next();
            }
        }
        
        return null;
    }

}