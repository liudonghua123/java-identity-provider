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

import java.util.Objects;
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
 * A descriptor for a subject canonicalization flow or {@link SubjectCanonicalizer} implementation.
 * 
 * <p>
 * A flow models a sequence of profile actions that performs canonicalization of a {@link javax.security.auth.Subject}
 * into a string-form principal name. Flows can do essentially anything, including interact with the subject, but must
 * include an activation predicate to indicate their suitability based on the content of the context tree, particularly
 * the required {@link SubjectCanonicalizationContext} child context.
 * </p>
 * 
 * <p>Since 5.2, a more common alternative to a flow is to implement the functional {@link SubjectCanonicalizer}
 * interface, which allows a procedural implementation when there is no particular reason to leverage a web flow.</p>
 */
public class SubjectCanonicalizationFlowDescriptor extends AbstractIdentifiableInitializableComponent implements
        FlowDescriptor, Predicate<ProfileRequestContext> {

    /** Optional flow ID that may differ from component ID. */
    @NonnullAfterInit private String flowId;
    
    /** Predicate that must be true for this flow to be usable for a given request. */
    @Nonnull private Predicate<ProfileRequestContext> activationCondition;
    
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
     * Sets the webflow ID for this descriptor.
     * 
     * <p>This defaults to the component ID, but can be overridden to allow multiple
     * components to be defined for a given webflow.</p>
     * 
     * @param id webflow ID
     * 
     * @since 5.2.0
     */
    public void setFlowId(@Nullable final String id) {
        checkSetterPreconditions();
        
        Constraint.isFalse(this instanceof SubjectCanonicalizer,
                "Flow ID cannot be set on inline c14n implementation.");
        
        flowId = StringSupport.trimOrNull(id);
        if (id != null) {
            Constraint.isTrue(flowId.startsWith("c14n/"), "Flow ID must begin with c14n/ prefix.");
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
        
    /** {@inheritDoc} */
    @Override
    protected void doInitialize() throws ComponentInitializationException {
        super.doInitialize();
        
        if (flowId == null && !(this instanceof SubjectCanonicalizer)) {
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
        // Random value to offset hashes vs. other components with IDs, and a null guard.
        final String id = getId();
        if (id != null) {
            return 5544 + id.hashCode();
        } else {
            return 5544;
        }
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
            return Objects.equals(getId(), scfd.getId());
        }

        return false;
    }

    /** {@inheritDoc} */
    @Override
    public String toString() {
        return MoreObjects.toStringHelper(this)
                .add("id", getId())
                .add("flowId", getFlowId())
                .toString();
    }

}