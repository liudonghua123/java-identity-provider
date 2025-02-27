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

import java.util.function.Function;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.opensaml.profile.action.EventIds;

import net.shibboleth.idp.authn.AbstractSubjectCanonicalizer;
import net.shibboleth.idp.authn.SubjectCanonicalizer;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.shared.annotation.constraint.NonnullAfterInit;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.logic.Constraint;

/**
 * A {@link SubjectCanonicalizer} that delegates implementation to a function, allowing
 * scripted/etc. use.
 * 
 * @since 5.2.0
 */
public class FunctionSubjectCanonicalization extends AbstractSubjectCanonicalizer {
    
    /** Implementation of flow. */
    @NonnullAfterInit private Function<SubjectCanonicalizationContext,String> delegatedFunction;
    
    /**
     * Set the function to use. 
     * 
     * @param f function to use
     */
    public void setFunction(@Nonnull final Function<SubjectCanonicalizationContext,String> f) {
        checkSetterPreconditions();
        
        delegatedFunction = Constraint.isNotNull(f, "Delegated function cannot be null");
    }
    
    /** {@inheritDoc} */
    @Override
    protected void doInitialize() throws ComponentInitializationException {
        super.doInitialize();
        
        if (delegatedFunction == null) {
            throw new ComponentInitializationException("Delegated function cannot be null");
        }
    }

    /** {@inheritDoc} */
    @Override
    @Nullable public String doApply(@Nonnull final SubjectCanonicalizationContext c14nContext) {
        final String result = delegatedFunction.apply(c14nContext);
        if (EventIds.PROCEED_EVENT_ID.equals(result)) {
            final String s = c14nContext.getPrincipalName();
            if (s != null) {
                c14nContext.setPrincipalName(applyTransforms(s));
            }
        }
        return result;
    }

}