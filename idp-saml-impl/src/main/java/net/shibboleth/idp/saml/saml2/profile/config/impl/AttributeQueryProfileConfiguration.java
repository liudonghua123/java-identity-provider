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

package net.shibboleth.idp.saml.saml2.profile.config.impl;

import java.util.Collection;
import java.util.function.Function;
import java.util.function.Predicate;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.opensaml.messaging.context.MessageContext;
import org.opensaml.profile.context.ProfileRequestContext;
import org.opensaml.profile.logic.NoConfidentialityMessageChannelPredicate;
import org.opensaml.profile.logic.NoIntegrityMessageChannelPredicate;

import net.shibboleth.idp.attribute.IdPAttribute;
import net.shibboleth.shared.annotation.constraint.NotEmpty;
import net.shibboleth.shared.annotation.constraint.NotLive;
import net.shibboleth.shared.annotation.constraint.Unmodifiable;
import net.shibboleth.shared.collection.CollectionSupport;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.logic.FunctionSupport;
import net.shibboleth.shared.logic.PredicateSupport;
import net.shibboleth.shared.primitive.StringSupport;

/** Configuration support for IdP SAML 2.0 attribute query profile. */
public class AttributeQueryProfileConfiguration extends AbstractSAML2AssertionProducingProfileConfiguration
        implements net.shibboleth.idp.saml.saml2.profile.config.AttributeQueryProfileConfiguration {
    
    /** Name of profile counter. */
    @Nonnull @NotEmpty public static final String PROFILE_COUNTER = "net.shibboleth.idp.profiles.sam2.query.attribute";
    
    /** Whether the FriendlyName attribute should be randomized when encoding Attributes. */
    @Nonnull private Predicate<ProfileRequestContext> randomizeFriendlyNamePredicate;

    /** Lookup strategy for requested IdP attribute names to pass into resolver. */
    @Nonnull private Function<ProfileRequestContext,Collection<String>> requestedIdPAttributeNamesLookupStrategy;
    
    /** Lookup strategy for attribute recipient group ID. */
    @Nonnull private Function<ProfileRequestContext,String> attributeRecipientGroupIDLookupStrategy;
    
    /** Predicate used to determine if SOAP-based requests should be signed. */
    @Nonnull private Predicate<MessageContext> signSOAPRequestsPredicate;
    
    /** Predicate used to determine if SOAP-based requests should use client TLS. */
    @Nonnull private Predicate<MessageContext> clientTLSSOAPRequestsPredicate;
    
    /** Constructor. */
    public AttributeQueryProfileConfiguration() {
        this(PROFILE_ID);
    }

    /**
     * Constructor.
     * 
     * @param profileId unique ID for this profile
     */
    protected AttributeQueryProfileConfiguration(@Nonnull @NotEmpty final String profileId) {
        super(profileId);
        setSignResponsesPredicate(new NoIntegrityMessageChannelPredicate());
        setEncryptAssertionsPredicate(new NoConfidentialityMessageChannelPredicate());
        randomizeFriendlyNamePredicate = PredicateSupport.alwaysFalse();
        requestedIdPAttributeNamesLookupStrategy = FunctionSupport.constant(null);
        attributeRecipientGroupIDLookupStrategy = FunctionSupport.constant(null);
        
        signSOAPRequestsPredicate = new org.opensaml.messaging.logic.NoIntegrityMessageChannelPredicate();
        final Predicate<MessageContext> cltsrp =
                new org.opensaml.messaging.logic.NoIntegrityMessageChannelPredicate().negate();
        assert cltsrp!=null;
        clientTLSSOAPRequestsPredicate = cltsrp;
    }

    /** {@inheritDoc} */
    public boolean isRandomizeFriendlyName(@Nullable final ProfileRequestContext profileRequestContext) {
        return randomizeFriendlyNamePredicate.test(profileRequestContext);
    }
    
    /**
     * Set whether to randomize/perturb the FriendlyName attribute when encoding SAML 2.0 Attributes to
     * enable probing of invalid behavior by relying parties.
     * 
     * @param flag flag to set
     * 
     * @since 5.1.0
     */
    public void setRandomizeFriendlyName(final boolean flag) {
        randomizeFriendlyNamePredicate = PredicateSupport.constant(flag);
    }
    
    /**
     * Set condition to determine whether to randomize/perturb the FriendlyName attribute when encoding
     * SAML 2.0 Attributes to enable probing of invalid behavior by relying parties.
     * 
     * @param condition condition to set
     * 
     * @since 5.1.0
     */
    public void setRandomizeFriendlyNamePredicate(@Nonnull final Predicate<ProfileRequestContext> condition) {
        randomizeFriendlyNamePredicate = Constraint.isNotNull(condition, "Condition cannot be null");
    }

    /** {@inheritDoc} */
    public boolean isResolveAttributes(@Nullable final ProfileRequestContext profileRequestContext) {
        return true;
    }

    /** {@inheritDoc} */
    @Nonnull @Unmodifiable @NotLive public Collection<String> getRequestedIdPAttributeNames(
            @Nullable final ProfileRequestContext profileRequestContext) {
        final Collection<String> names = requestedIdPAttributeNamesLookupStrategy.apply(profileRequestContext);
        if (names != null) {
            return CollectionSupport.copyToSet(names);
        }
        return CollectionSupport.emptySet();
    }
    
    /**
     * Set {@link IdPAttribute} names to resolve (if resolving attributes). 
     * 
     * @param names {@link IdPAttribute} names to resolve
     * 
     * @since 5.2.0
     */
    public void setRequestedIdPAttributeNames(@Nullable final Collection<String> names) {
        if (names == null || names.isEmpty()) {
            requestedIdPAttributeNamesLookupStrategy = FunctionSupport.constant(null);
        } else {
            requestedIdPAttributeNamesLookupStrategy = FunctionSupport.constant(
                    CollectionSupport.copyToSet(StringSupport.normalizeStringCollection(names)));
        }
    }
    
    /**
     * Lookup strategy for {@link IdPAttribute} names to resolve (if resolving attributes).
     * 
     * @param strategy lookup strategy
     * 
     * @since 5.2.0
     */
    public void setRequestedIdPAttributeNamesLookupStrategy(
            @Nonnull final Function<ProfileRequestContext,Collection<String>> strategy) {
        requestedIdPAttributeNamesLookupStrategy =
                Constraint.isNotNull(strategy, "Requested IdPAttribute names lookup strategy cannot be null");
    }
    
    /** {@inheritDoc} */
    @Nullable public String getAttributeRecipientGroupID(@Nullable final ProfileRequestContext profileRequestContext) {
        return attributeRecipientGroupIDLookupStrategy.apply(profileRequestContext);
    }
    
    /**
     * Set the group of services for which attributes are being resolved.
     * 
     * @param groupID group identifier
     * 
     * @since 5.2.0
     */
    public void setAttributeRecipientGroupID(@Nullable final String groupID) {
        attributeRecipientGroupIDLookupStrategy = FunctionSupport.constant(groupID);
    }

    /**
     * Set the lookup strategy for the group of services for which attributes are being resolved.
     * 
     * @param strategy  lookup strategy
     * 
     * @since 5.2.0
     */
    public void setAttributeRecipientGroupIDLookupStrategy(
            @Nonnull final Function<ProfileRequestContext,String> strategy) {
        attributeRecipientGroupIDLookupStrategy =
                Constraint.isNotNull(strategy, "Group ID lookup strategy cannot be null");
    }
    
    /** {@inheritDoc} */
    public boolean isSignSOAPRequests(@Nullable final MessageContext messageContext) {
        return signSOAPRequestsPredicate.test(messageContext);
    }

    /**
     * Set whether SOAP-based requests should be signed.
     * 
     * @param flag flag to set
     * 
     * @since 5.2.0
     */
    public void setSignSOAPRequests(final boolean flag) {
        signSOAPRequestsPredicate = flag ? PredicateSupport.alwaysTrue() : PredicateSupport.alwaysFalse();
    }
    
    /**
     * Set the predicate used to determine if SOAP-based requests should be signed.
     * 
     * @param predicate the predicate
     * 
     * @since 5.2.0
     */
    public void setSignSOAPRequestsPredicate(@Nonnull final Predicate<MessageContext> predicate) {
        signSOAPRequestsPredicate = Constraint.isNotNull(predicate, 
                "Predicate used to determine SOAP-based signing cannot be null");
    }

    /** {@inheritDoc} */
    public boolean isClientTLSSOAPRequests(@Nullable final MessageContext messageContext) {
        return clientTLSSOAPRequestsPredicate.test(messageContext);
    }
    
    /**
     * Set whether SOAP-based requests should use client TLS.
     * 
     * @param flag flag to set
     * 
     * @since 5.2.0
     */
    public void setClientTLSSOAPRequests(final boolean flag) {
        clientTLSSOAPRequestsPredicate = flag ? PredicateSupport.alwaysTrue() : PredicateSupport.alwaysFalse();
    }
    
    /**
     * Set the predicate used to determine if SOAP-based requests should use client TLS.
     * 
     * @param predicate the predicate
     * 
     * @since 5.2.0
     */
    public void setClientTLSSOAPRequestsPredicate(@Nonnull final Predicate<MessageContext> predicate) {
        clientTLSSOAPRequestsPredicate = Constraint.isNotNull(predicate, 
                "Predicate used to determine SOAP-based client TLS use cannot be null");
    }

}