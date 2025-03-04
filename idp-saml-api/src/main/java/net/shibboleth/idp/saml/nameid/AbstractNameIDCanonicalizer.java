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

package net.shibboleth.idp.saml.nameid;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.slf4j.Logger;

import net.shibboleth.idp.authn.AbstractSubjectCanonicalizer;
import net.shibboleth.idp.authn.AuthnEventIds;
import net.shibboleth.idp.authn.SubjectCanonicalizer;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.shared.annotation.constraint.NonnullAfterInit;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.primitive.LoggerFactory;

/**
 * Base class for "inline" implementations of SAML c14n flows.
 * 
 * @since 5.2.0
 */
public abstract class AbstractNameIDCanonicalizer extends NameIDCanonicalizationFlowDescriptor
        implements SubjectCanonicalizer {

    /** Class logger. */
    @Nonnull private final Logger log = LoggerFactory.getLogger(AbstractSubjectCanonicalizer.class);
    
    /** Cached log prefix. */
    @NonnullAfterInit private String logPrefix;

    /** {@inheritDoc} */
    @Override
    protected void doInitialize() throws ComponentInitializationException {
        super.doInitialize();
        
        logPrefix = "SubjectCanonicalizer " + ensureId() + ":";
    }

    
    /**
     * Performs this c14n action's pre-execute step. Default implementation just returns true iff a subject
     * is set.
     * 
     * @param c14nContext the current subject canonicalization context
     * 
     * @return event indicating result of function
     */
    @Nullable public String apply(@Nullable final SubjectCanonicalizationContext c14nContext) {
        checkComponentActive();
        
        if (c14nContext == null) {
            return AuthnEventIds.INVALID_SUBJECT_C14N_CTX;
        }
        
        if (c14nContext.getSubject() == null) {
            log.error("{} No Subject found in context", getLogPrefix());
            return AuthnEventIds.INVALID_SUBJECT_C14N_CTX;
        }
        
        return doApply(c14nContext);
    }
    
    /**
     * Performs c14n if possible.
     * 
     * @param c14nContext the current subject canonicalization context
     * 
     * @return event indicating result of function
     */
    protected abstract @Nullable String doApply(@Nonnull final SubjectCanonicalizationContext c14nContext);
        
    /**
     * Return a prefix for logging messages for this component.
     * 
     * @return a string for insertion at the beginning of any log messages
     */
    @NonnullAfterInit protected String getLogPrefix() {
        return logPrefix;
    }

}