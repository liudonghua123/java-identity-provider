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

package net.shibboleth.idp.profile.impl;

import java.util.function.Predicate;

import javax.annotation.Nullable;

import org.opensaml.messaging.context.MessageContext;
import org.opensaml.profile.context.ProfileRequestContext;


/**
 * Condition that returns the result of evaluating {@link ResolverTestRequest#getUnfiltered()}.
 * 
 * <p>The condition evaluates false in any scenarios in which the relevant message does not
 * exist.</p>
 * 
 * @since 5.2.2
 */
public class ResolverTestUnfilteredPredicate implements Predicate<ProfileRequestContext> {

    /** {@inheritDoc} */
    public boolean test(@Nullable final ProfileRequestContext input) {
        
        final MessageContext mc = input != null ? input.getInboundMessageContext() : null;
        if (mc != null && mc.getMessage() instanceof ResolverTestRequest req) {
            return req.getUnfiltered();
        }
        
        return false;
    }
    
}