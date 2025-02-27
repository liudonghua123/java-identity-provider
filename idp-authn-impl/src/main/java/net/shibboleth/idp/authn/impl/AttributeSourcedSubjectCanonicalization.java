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

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import javax.security.auth.Subject;

import org.opensaml.messaging.context.navigate.ChildContextLookup;
import org.opensaml.messaging.context.navigate.RecursiveTypedParentContextLookup;
import org.opensaml.profile.action.EventIds;
import org.opensaml.profile.context.ProfileRequestContext;
import org.slf4j.Logger;

import net.shibboleth.idp.attribute.IdPAttribute;
import net.shibboleth.idp.attribute.IdPAttributeValue;
import net.shibboleth.idp.attribute.ScopedStringAttributeValue;
import net.shibboleth.idp.attribute.StringAttributeValue;
import net.shibboleth.idp.attribute.context.AttributeContext;
import net.shibboleth.idp.attribute.resolver.AttributeResolver;
import net.shibboleth.idp.attribute.resolver.ResolutionException;
import net.shibboleth.idp.attribute.resolver.context.AttributeResolutionContext;
import net.shibboleth.idp.authn.AbstractSubjectCanonicalizer;
import net.shibboleth.idp.authn.AuthnEventIds;
import net.shibboleth.idp.authn.SubjectCanonicalizer;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.idp.authn.context.SubjectContext;
import net.shibboleth.idp.authn.context.navigate.SubjectContextPrincipalLookupFunction;
import net.shibboleth.idp.authn.principal.IdPAttributePrincipal;
import net.shibboleth.profile.context.navigate.IssuerLookupFunction;
import net.shibboleth.profile.context.navigate.RelyingPartyIdLookupFunction;
import net.shibboleth.shared.annotation.constraint.NonnullAfterInit;
import net.shibboleth.shared.collection.CollectionSupport;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.logic.FunctionSupport;
import net.shibboleth.shared.logic.PredicateSupport;
import net.shibboleth.shared.primitive.LoggerFactory;
import net.shibboleth.shared.primitive.StringSupport;
import net.shibboleth.shared.service.ReloadableService;
import net.shibboleth.shared.service.ServiceException;
import net.shibboleth.shared.service.ServiceableComponent;

/**
 * A {@link SubjectCanonicalizer} that resolves attributes and then extracts a resolved {@link IdPAttribute} value
 * from an {@link AttributeContext} child obtained via lookup function (by default a child of the
 * {@link SubjectCanonicalizationContext}), and uses it as the result of subject canonicalization.
 * 
 * <p>String and scoped attribute values are supported.</p>
 * 
 * @since 5.2.0
 */
public class AttributeSourcedSubjectCanonicalization extends AbstractSubjectCanonicalizer {
    
    /** Class logger. */
    @Nonnull private final Logger log = LoggerFactory.getLogger(AttributeSourcedSubjectCanonicalization.class);

    /** Attribute resolver service. */
    @NonnullAfterInit private ReloadableService<AttributeResolver> resolverService;
    
    /** Condition controlling whether to run the attribute resolver. */
    @Nonnull private Predicate<ProfileRequestContext> resolutionCondition;
    
    /** Delimiter to use for scoped attribute serialization. */
    private char delimiter;
    
    /** Whether to also (or instead) check the original Subject for {@link IdPAttributePrincipal}s. */
    private boolean resolveFromSubject;
    
    /** Attributes to resolve if explicit. */
    @Nonnull private Collection<String> attributesToResolve;
    
    /** Ordered list of attributes to look for and read from. */
    @Nonnull private List<String> attributeSourceIds;
        
    /** Strategy used to locate the identity of the issuer associated with the attribute resolution. */
    @Nullable private Function<ProfileRequestContext,String> issuerLookupStrategy;

    /** Strategy used to locate the identity of the recipient associated with the attribute resolution. */
    @Nullable private Function<ProfileRequestContext,String> recipientLookupStrategy;
    
    /** Strategy used to locate the principal name associated with the attribute resolution. */
    @Nullable private Function<ProfileRequestContext,String> principalNameLookupStrategy;
    
    /** Constructor. */
    public AttributeSourcedSubjectCanonicalization() {
        delimiter = '@';
        attributesToResolve = CollectionSupport.emptyList();
        attributeSourceIds = CollectionSupport.emptyList();
        
        resolutionCondition = PredicateSupport.alwaysTrue();
        
        issuerLookupStrategy = new IssuerLookupFunction();
        recipientLookupStrategy = new RelyingPartyIdLookupFunction();
        
        principalNameLookupStrategy =
                new SubjectContextPrincipalLookupFunction().compose(
                        new ChildContextLookup<>(SubjectContext.class));
    }
    
    /**
     * Set the {@link AttributeResolver} service instance to use.
     * 
     * @param service service to use
     */
    public void setAttributeResolver(@Nonnull final ReloadableService<AttributeResolver> service) {
        checkSetterPreconditions();
        resolverService = Constraint.isNotNull(service, "AttributeResolver service cannot be null");
    }
    
    /**
     * Set a condition to evaluate to decide whether to resolve attributes.
     * 
     * <p>Defaults to true.</p>
     * 
     * @param condition condition to set
     */
    public void setResolutionCondition(@Nonnull final Predicate<ProfileRequestContext> condition) {
        checkSetterPreconditions();
        resolutionCondition = Constraint.isNotNull(condition, "Attribute resolution condition cannot be null");
    }
    
    /**
     * Set the delimiter to use for serializing scoped attribute values.
     * 
     * <p>Defaults to '@'.</p>
     * 
     * @param ch delimiter to use
     */
    public void setScopedDelimiter(final char ch) {
        checkSetterPreconditions();
        delimiter = ch;
    }
    
    /**
     * Whether to include any {@link IdPAttributePrincipal} objects found in the input {@link Subject}
     * when searching for a matching attribute ID.
     * 
     * <p>Defaults to false.</p>
     * 
     * @param flag flag to set
     */
    public void setResolveFromSubject(final boolean flag) {
        checkSetterPreconditions();
        resolveFromSubject = flag;
    }
    
    /**
     * Set the attribute IDs to resolve.
     * 
     * @param ids   attribute IDs to resolve
     */
    public void setAttributesToResolve(@Nonnull final Collection<String> ids) {
        checkSetterPreconditions();
        attributesToResolve = StringSupport.normalizeStringCollection(ids);
    }
    
    /**
     * Set the attribute IDs to read from in order of preference.
     * 
     * @param ids   attribute IDs to read from
     */
    public void setAttributeSourceIds(@Nonnull final List<String> ids) {
        checkSetterPreconditions();
        attributeSourceIds = new ArrayList<>(StringSupport.normalizeStringCollection(ids));
    }
    
    /**
     * Set the strategy used to lookup the issuer for this attribute resolution.
     * 
     * @param strategy  lookup strategy
     */
    public void setIssuerLookupStrategy(@Nullable final Function<ProfileRequestContext,String> strategy) {
        checkSetterPreconditions();
        issuerLookupStrategy = strategy;
    }

    /**
     * Set the strategy used to lookup the recipient for this attribute resolution.
     * 
     * @param strategy  lookup strategy
     */
    public void setRecipientLookupStrategy(@Nullable final Function<ProfileRequestContext,String> strategy) {
        checkSetterPreconditions();
        recipientLookupStrategy = strategy;
    }
    
    /**
     * Set the strategy used to locate the principal name for this attribute resolution.
     * 
     * @param strategy lookup strategy
     */
    public void setPrincipalNameLookupStrategy(@Nullable final Function<ProfileRequestContext,String> strategy) {
        checkSetterPreconditions();
        principalNameLookupStrategy = strategy;
    }
    
    /** {@inheritDoc} */
    @Override
    protected void doInitialize() throws ComponentInitializationException {
        super.doInitialize();
        
        if (attributeSourceIds.isEmpty()) {
            throw new ComponentInitializationException("Attribute source ID list cannot be empty");
        } else if (resolverService == null) {
            throw new ComponentInitializationException("AttributeResolver service cannot be null");
        }
    }
    
    /** {@inheritDoc} */
    @Override
    @Nullable protected String doApply(@Nonnull final SubjectCanonicalizationContext c14nContext) {

        // Find first PRC walking up from c14n context.
        final ProfileRequestContext profileRequestContext =
                new RecursiveTypedParentContextLookup<>(ProfileRequestContext.class).apply(c14nContext);
        if (profileRequestContext == null) {
            log.error("{} Unable to locate ProfileRequestContext", getLogPrefix());
            return AuthnEventIds.INVALID_SUBJECT_C14N_CTX;
        }

        final Map<String,IdPAttribute> subjectSourcedAttributes;
        if (resolveFromSubject) {
            subjectSourcedAttributes = extractSubjectSourcedAttributes(c14nContext);
        } else {
            subjectSourcedAttributes = CollectionSupport.emptyMap();
        }
        
        final Map<String,IdPAttribute> resolvedAttributes;
        if (resolutionCondition.test(profileRequestContext)) {
            resolvedAttributes = resolveAttributes(profileRequestContext, c14nContext);
        } else {
            log.debug("{} Skipping attribute resolution based on configured condition", getLogPrefix());
            resolvedAttributes = CollectionSupport.emptyMap();
        }
        
        for (final String id : attributeSourceIds) {
            
            IdPAttribute attr = subjectSourcedAttributes.get(id);
            if (attr != null) {
                final String result = findValue(attr);
                if (result != null) {
                    c14nContext.setPrincipalName(result);
                    return EventIds.PROCEED_EVENT_ID;
                }
            } else {
                attr = resolvedAttributes.get(id);
                if (attr != null) {
                    final String result = findValue(attr);
                    if (result != null) {
                        c14nContext.setPrincipalName(result);
                        return EventIds.PROCEED_EVENT_ID;
                    }
                }
            }
        }
        
        log.info("{} Attribute sources {} did not produce a usable identifier", getLogPrefix(), attributeSourceIds);
        return AuthnEventIds.INVALID_SUBJECT;
    }
    
    /**
     * Extract and populate a map of any attributes found in the Subject.
     * 
     * @param c14nContext source of Subject
     * 
     * @return possibly empty map
     */
    @Nonnull private Map<String,IdPAttribute> extractSubjectSourcedAttributes(
            @Nonnull final SubjectCanonicalizationContext c14nContext) {
        
        final Subject subject = Constraint.isNotNull(c14nContext.getSubject(), "Expected a non-null Subject");
        
        final Set<IdPAttributePrincipal> subjectSourced = subject.getPrincipals(IdPAttributePrincipal.class);
        if (subjectSourced != null && !subjectSourced.isEmpty()) {
            final Map<String,IdPAttribute> subjectSourcedAttributes = new HashMap<>(subjectSourced.size());
            subjectSourced.forEach(a -> subjectSourcedAttributes.put(a.getAttribute().getId(), a.getAttribute()));
            return subjectSourcedAttributes;
        }
        
        return CollectionSupport.emptyMap();
    }
    
    /**
     * Perform attribute resolution inline.
     * 
     * @param profileRequestContext profile request context
     * @param c14nContext subject c14n context
     * 
     * @return the resolved map of attributes
     */
    private Map<String,IdPAttribute> resolveAttributes(@Nonnull final ProfileRequestContext profileRequestContext, 
            @Nonnull final SubjectCanonicalizationContext c14nContext) {
        
        final AttributeResolutionContext resolutionContext =
                c14nContext.ensureSubcontext(AttributeResolutionContext.class);
        
        resolutionContext.setProfileRequestContextLookupStrategy(FunctionSupport.constant(profileRequestContext));

        final var flow = c14nContext.getAttemptedFlow();
        if (flow != null) {
            resolutionContext.setResolutionLabel(flow.ensureId());
        }
        resolutionContext.setRequestedIdPAttributeNames(attributesToResolve);
        if (null != principalNameLookupStrategy) {
            resolutionContext.setPrincipal(principalNameLookupStrategy.apply(profileRequestContext));
        }
        if (recipientLookupStrategy != null) {
            resolutionContext.setAttributeRecipientID(recipientLookupStrategy.apply(profileRequestContext));
        }
        if (issuerLookupStrategy != null) {
            resolutionContext.setAttributeIssuerID(issuerLookupStrategy.apply(profileRequestContext));
        }

        try (final ServiceableComponent<AttributeResolver> component =
                resolverService.getServiceableComponent()) {
            final AttributeResolver attributeResolver = component.getComponent();
            attributeResolver.resolveAttributes(resolutionContext);
            c14nContext.removeSubcontext(resolutionContext);

            return resolutionContext.getResolvedIdPAttributes();
        } catch (final ResolutionException e) {
            c14nContext.removeSubcontext(resolutionContext);
            log.error("{} Error resolving attributes", getLogPrefix(), e);
            return CollectionSupport.emptyMap();
        } catch (final ServiceException e) {
            c14nContext.removeSubcontext(resolutionContext);
            log.error("{} Invalid AttributeResolver configuration", getLogPrefix(), e);
            return CollectionSupport.emptyMap();
        }
    }
    
    /**
     * Check for a compatible value in the input attribute.
     * 
     * @param attribute input attribute
     * 
     * @return value to use for result, or null
     */
    @Nullable private String findValue(@Nonnull final IdPAttribute attribute) {
        
        for (final IdPAttributeValue val : attribute.getValues()) {
            if (val instanceof ScopedStringAttributeValue) {
                final ScopedStringAttributeValue scoped = (ScopedStringAttributeValue) val;
                final String withScope = scoped.getValue() + delimiter + scoped.getScope();
                log.debug("{} Using attribute {} scoped value {} as input to transforms", getLogPrefix(),
                        attribute.getId(), withScope);
                return applyTransforms(withScope);
            } else if (val instanceof StringAttributeValue) {
                final StringAttributeValue stringVal = (StringAttributeValue) val;
                if (stringVal.getValue() == null || stringVal.getValue().isEmpty()) {
                    log.debug("{} Ignoring null/empty string value", getLogPrefix());
                    continue;
                }
                log.debug("{} Using attribute {} string value {} as input to transforms", getLogPrefix(),
                        attribute.getId(), stringVal.getValue());
                return applyTransforms(stringVal.getValue());
            } else {
                log.warn("{} Unsupported attribute value type: {}", getLogPrefix(), val.getClass().getName());
            }
        }
        return null;
    }
}
