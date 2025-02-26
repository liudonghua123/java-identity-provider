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

package net.shibboleth.idp.saml.nameid.impl;

import java.util.Set;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import javax.security.auth.Subject;

import org.opensaml.profile.action.EventIds;
import org.opensaml.saml.saml1.core.NameIdentifier;
import org.opensaml.saml.saml1.profile.SAML1ObjectSupport;
import org.slf4j.Logger;

import net.shibboleth.idp.authn.AbstractSubjectCanonicalizer;
import net.shibboleth.idp.authn.AuthnEventIds;
import net.shibboleth.idp.authn.SubjectCanonicalizationFlowDescriptor;
import net.shibboleth.idp.authn.SubjectCanonicalizer;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.idp.saml.authn.principal.NameIdentifierPrincipal;
import net.shibboleth.idp.saml.nameid.NameDecoderException;
import net.shibboleth.idp.saml.nameid.NameIDCanonicalizationFlowDescriptor;
import net.shibboleth.idp.saml.nameid.NameIdentifierDecoder;
import net.shibboleth.shared.annotation.constraint.NonnullAfterInit;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.primitive.LoggerFactory;

/**
 * A {@link SubjectCanonicalizer} that transforms the input {@link javax.security.auth.Subject}
 * into a principal name by searching for one and only one {@link NameIdentifierPrincipal} custom principal,
 * using an injected {@link NameIdentifierDecoder} to carry out the process.
 */
public class NameIdentifierCanonicalization extends AbstractSubjectCanonicalizer {
    
    /** Class logger. */
    @Nonnull private final Logger log = LoggerFactory.getLogger(NameIdentifierCanonicalization.class);
    
    /** Supplies logic for decoding the {@link NameIdentifier} into a principal. */
    @NonnullAfterInit private NameIdentifierDecoder decoder;

    /**
     * Get the class responsible for decoding the {@link NameIdentifier} into a principal.
     * 
     * @return the decoder
     */
    @NonnullAfterInit public NameIdentifierDecoder getDecoder() {
        return decoder;
    }

    /**
     * Set the class responsible for decoding the {@link NameIdentifier} into a principal.
     * 
     * @param theDecoder the decoder
     */
    public void setDecoder(@Nonnull final NameIdentifierDecoder theDecoder) {
        checkSetterPreconditions();
        decoder = Constraint.isNotNull(theDecoder, "NameIdentifierDecoder cannot be null");
    }
    
    /** {@inheritDoc} */
    @Override protected void doInitialize() throws ComponentInitializationException {
        super.doInitialize();
        
        if (null == decoder) {
            throw new ComponentInitializationException(getLogPrefix() + " decoder not supplied");
        }
    }

    /** {@inheritDoc} */
    @Override
    @Nullable protected String doApply(@Nonnull final SubjectCanonicalizationContext c14nContext) {

        final NameIdentifierPrincipal prin = getNameIdentifierPrincipal(c14nContext);
        if (prin == null) {
            return null;
        }
        
        try {
            c14nContext.setPrincipalName(decoder.decode(c14nContext, prin.getNameIdentifier()));
            if (c14nContext.getPrincipalName() == null) {
                return AuthnEventIds.INVALID_SUBJECT;
            }
            return EventIds.PROCEED_EVENT_ID;
        } catch (final NameDecoderException e) {
            c14nContext.setException(e);
            return AuthnEventIds.SUBJECT_C14N_ERROR;
        }
    }

    /**
     * Helper method that returns the first and only {@link NameIdentifierPrincipal} provided it matches a valid Format,
     * returning null otherwise.
     * 
     * @param c14nContext input context
     * 
     * @return the only matching principal or null
     */
    @Nullable private NameIdentifierPrincipal getNameIdentifierPrincipal(
            @Nonnull final SubjectCanonicalizationContext c14nContext) {
        
        if (c14nContext.getSubject() != null) {
            final Subject subject = c14nContext.getSubject();
            assert subject != null;
            final Set<NameIdentifierPrincipal> nameIDs = subject.getPrincipals(NameIdentifierPrincipal.class);
            if (nameIDs == null || nameIDs.isEmpty()) {
                log.debug("{} No NameIdentifierPrincipals were found", getLogPrefix());
                return null;
            } else if (nameIDs.size() > 1) {
                log.debug("{} Multiple NameIdentifierPrincipals were found", getLogPrefix());
                return null;
            }
            final NameIdentifierPrincipal prin = nameIDs.iterator().next();
            String format = prin.getNameIdentifier().getFormat();
            if (format == null) {
                format = NameIdentifier.UNSPECIFIED;
            }
            if (formatMatches(c14nContext, format)) {
                return prin;
            } else {
                log.debug("{} Format not supported", getLogPrefix());
            }
        }
        
        return null;
    }

    /**
     * Check the format against the relevant flow descriptor's format list.
     * 
     * @param c14nContext the current c14n context
     * @param format the format to check
     * 
     * @return true iff the format matches
     */
    private boolean formatMatches(@Nonnull final SubjectCanonicalizationContext c14nContext,
            @Nonnull final String format) {

        final SubjectCanonicalizationFlowDescriptor flowDescriptor = c14nContext.getAttemptedFlow();

        log.debug("{} Attempting to match format '{}'", getLogPrefix(), format);

        if (null == flowDescriptor) {
            log.error("{} Supplied context has no active FlowDescriptor", getLogPrefix());
            return false;
        }

        if (!(flowDescriptor instanceof NameIDCanonicalizationFlowDescriptor)) {
            log.error("{} Flow Descriptor named {} is not appropriate for NameID canonicalization.  Use class=\"{}\"",
                    getLogPrefix(), flowDescriptor.getId(),
                    NameIDCanonicalizationFlowDescriptor.class.getCanonicalName());
            return false;
        }

        final NameIDCanonicalizationFlowDescriptor nameIDDescriptor =
                (NameIDCanonicalizationFlowDescriptor) flowDescriptor;

        for (final String testFormat : nameIDDescriptor.getFormats()) {
            if (SAML1ObjectSupport.areNameIdentifierFormatsEquivalent(testFormat, format)) {
                log.debug("{} Format matches {}", getLogPrefix(), testFormat);
                return true;
            }
        }

        log.debug("{} No format matches", getLogPrefix());
        return false;
    }
    
}