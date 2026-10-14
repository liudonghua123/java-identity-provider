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

package net.shibboleth.idp.logging;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.boolex.EvaluationException;
import ch.qos.logback.core.boolex.EventEvaluatorBase;

import java.util.regex.Pattern;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Port of contributed logback Evaluator for log filtering replacing the
 * Janino-based feature removed from logback for "reasons".
 */
public class LogbackEvaluator extends EventEvaluatorBase<ILoggingEvent> {
    
    /** Filter against logger name/category. */
    @Nullable private Pattern loggerPattern;
    
    /** Filter against message. */
    @Nullable private Pattern messagePattern;

    /**
     * Sets the regular expression pattern to match against the logging name/category.
     * 
     * @param pattern pattern string to compile
     */
    public void setLoggerPattern(@Nonnull final String pattern) {
        loggerPattern = Pattern.compile(pattern);
     }

    /**
     * Sets the regular expression pattern to match against the logging message.
     * 
     * @param pattern pattern string to compile
     */
     public void setMessagePattern(@Nonnull final String pattern) {
        messagePattern = Pattern.compile(pattern);
     }
    
    /** {@inheritDoc} */
    @Override
    public boolean evaluate(final ILoggingEvent event) throws NullPointerException, EvaluationException {
        
        // Shouldn't happen?
        if (event == null) {
            return true;
        }

        // If logger doesn't match, we're false.
        if (loggerPattern != null && !loggerPattern.matcher(event.getLoggerName()).find()) {
            return false;
        }

        // If message doesn't match, we're false.
        if (messagePattern != null && !messagePattern.matcher(event.getFormattedMessage()).find()) {
            return false;
        }

        // If both patterns are null, we don't match, otherwise we must have matched anything set.
        return loggerPattern != null || messagePattern != null;
    }

}