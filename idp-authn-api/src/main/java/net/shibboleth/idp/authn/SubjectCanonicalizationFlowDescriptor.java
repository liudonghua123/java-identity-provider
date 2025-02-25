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

package net.shibboleth.idp.authn;

import java.util.function.Predicate;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.opensaml.profile.context.ProfileRequestContext;

import com.google.common.base.MoreObjects;

import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.idp.profile.FlowDescriptor;
import net.shibboleth.shared.annotation.constraint.NonnullAfterInit;
import net.shibboleth.shared.component.AbstractIdentifiableInitializableComponent;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.logic.PredicateSupport;
import net.shibboleth.shared.primitive.StringSupport;

/**
 * A descriptor for a subject canonicalization flow.
 * 
 * <p>
 * A flow models a sequence of profile actions that performs canonicalization of a {@link javax.security.auth.Subject}
 * into a string-form principal name. Flows can do essentially anything, including interact with the subject, but must
 * include an activation predicate to indicate their suitability based on the content of the context tree, particularly
 * the required {@link SubjectCanonicalizationContext} child context.
 * </p>
 */
public class SubjectCanonicalizationFlowDescriptor extends AbstractIdentifiableInitializableComponent implements
        FlowDescriptor, Predicate<ProfileRequestContext> {

    /** Optional flow ID that may differ from component ID. */
    @NonnullAfterInit private String flowId;
    
    /** Predicate that must be true for this flow to be usable for a given request. */
    @Nonnull private Predicate<ProfileRequestContext> activationCondition;

    /** Optional "inline" c14n implementation to execute without running a subflow. */
    @Nullable private SubjectCanonicalizer subjectCanonicalizer;
    
    /** Constructor. */
    public SubjectCanonicalizationFlowDescriptor() {
        activationCondition = PredicateSupport.alwaysTrue();
    }
    
    /**
     * Gets the flow ID for this descriptor (inclusive of the c14n/ prefix).
     * 
     * @return flow ID
     */
    @Nullable public String getFlowId() {
        return flowId;
    }

    /**
     * Sets the flow ID for this descriptor.
     * 
     * <p>This defaults to the component ID, but can be overridden to allow multiple
     * components to be defined for a given webflow.</p>
     * 
     * @param id
     * 
     * @since 5.2.0
     */
    public void setFlowId(@Nullable final String id) {
        checkSetterPreconditions();
        flowId = StringSupport.trimOrNull(id);
        if (id != null) {
            Constraint.isFalse(flowId.startsWith("c14n/"), "Flow ID must begin with c14n/ prefix.");
        }
    }
    
    /**
     * Set the activation condition in the form of a {@link Predicate} such that iff the condition evaluates to true
     * should the corresponding flow be allowed/possible.
     * 
     * @param condition predicate that controls activation of the flow
     */
    public void setActivationCondition(@Nonnull final Predicate<ProfileRequestContext> condition) {
        checkSetterPreconditions();
        activationCondition = Constraint.isNotNull(condition, "Activation condition predicate cannot be null");
    }
    
    /**
     * Get an "inline" implementation of subject c14n that does not require use of a Spring WebFlow.
     * 
     * @return implementation of {@link SubjectCanonicalizer} interface to use
     * 
     * @since 5.2.0
     */
    @Nullable public SubjectCanonicalizer getImplementation() {
        return subjectCanonicalizer;
    }
    
    /**
     * Set an "inline" implementation of subject c14n that does not require use of a Spring WebFlow.
     * 
     * @param impl implementation of {@link SubjectCanonicalizer} interface to use
     * 
     * @since 5.2.0
     */
    public void setImplementation(@Nullable final SubjectCanonicalizer impl) {
        checkSetterPreconditions();
        subjectCanonicalizer = impl;
    }
    
    /** {@inheritDoc} */
    @Override
    protected void doInitialize() throws ComponentInitializationException {
        super.doInitialize();
        
        if (subjectCanonicalizer != null) {
            if (flowId != null) {
                throw new ComponentInitializationException("Implementation object and flow ID are mutually exclusive.");
            }
        } else if (flowId == null) {
            // Backfill flow ID with component ID.
            flowId = ensureId();
            if (!flowId.startsWith("c14n/")) {
                throw new ComponentInitializationException("Defaulted flow ID must begin with c14n/ prefix.");
            }
        }
    }

    /** {@inheritDoc} */
    public boolean test(final ProfileRequestContext input) {
        checkComponentActive();
        return activationCondition.test(input);
    }
    
    /** {@inheritDoc} */
    @Override
    public int hashCode() {
        return getId().hashCode();
    }

    /** {@inheritDoc} */
    @Override
    public boolean equals(final Object obj) {
        if (obj == null) {
            return false;
        }

        if (obj == this) {
            return true;
        }

        if (obj instanceof SubjectCanonicalizationFlowDescriptor scfd) {
            return getId().equals(scfd.getId());
        }

        return false;
    }

    /** {@inheritDoc} */
    @Override
    public String toString() {
        return MoreObjects.toStringHelper(this).add("flowId", getId()).toString();
    }

}