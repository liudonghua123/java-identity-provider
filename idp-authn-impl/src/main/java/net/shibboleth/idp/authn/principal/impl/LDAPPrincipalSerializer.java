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

package net.shibboleth.idp.authn.principal.impl;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.security.Principal;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import javax.annotation.concurrent.ThreadSafe;
import javax.security.auth.login.LoginException;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonBuilderFactory;
import jakarta.json.JsonException;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonStructure;
import jakarta.json.JsonValue;
import jakarta.json.stream.JsonGenerator;

import org.ldaptive.LdapAttribute;
import org.ldaptive.LdapEntry;
import org.ldaptive.auth.AccountState;
import org.ldaptive.jaas.LdapPrincipal;
import org.slf4j.Logger;

import com.google.common.base.Strings;

import net.shibboleth.idp.authn.principal.AbstractPrincipalSerializer;
import net.shibboleth.shared.annotation.constraint.NotEmpty;
import net.shibboleth.shared.primitive.LoggerFactory;

/**
 * Principal serializer for {@link LdapPrincipal}.
 */
@ThreadSafe
public class LDAPPrincipalSerializer extends AbstractPrincipalSerializer<String> {

    /** Field name of principal name. */
    @Nonnull @NotEmpty private static final String PRINCIPAL_NAME_FIELD = "LDAPN";

    /** Field name of principal entry. */
    @Nonnull @NotEmpty private static final String PRINCIPAL_ENTRY_FIELD = "LDAPE";

    /** Field name of principal account state. */
    @Nonnull @NotEmpty private static final String PRINCIPAL_ACCOUNT_STATE_FIELD = "LDAPAS";

    /** Pattern used to determine if input is supported. */
    private static final Pattern JSON_PATTERN = Pattern.compile(
      "^\\{(\"LDAPN\":.+)(,\"LDAPE\":.+)?(,\"LDAPAS\":.+)?\\}$");

    /** Class logger. */
    @Nonnull private final Logger log = LoggerFactory.getLogger(LDAPPrincipalSerializer.class);
    
    /** JSON object builder factory. */
    @Nonnull private final JsonBuilderFactory objectBuilderFactory;

    /** Constructor. */
    public LDAPPrincipalSerializer() {
        final JsonBuilderFactory factory = Json.createBuilderFactory(null);
        assert factory != null;
        objectBuilderFactory = factory;
    }
    
    /** {@inheritDoc} */
    public boolean supports(@Nonnull final Principal principal) {
        return principal instanceof LdapPrincipal;
    }

    /** {@inheritDoc} */
    @Nonnull @NotEmpty public String serialize(@Nonnull final Principal principal) throws IOException {
        final StringWriter sink = new StringWriter(32);
        try (final JsonGenerator gen = getJsonGenerator(sink)) {
            gen.writeStartObject()
               .write(PRINCIPAL_NAME_FIELD, principal.getName());
            final LdapEntry entry = ((LdapPrincipal) principal).getLdapEntry();
            if (entry != null) {
                final JsonObjectBuilder objectBuilder = getJsonObjectBuilder();
                objectBuilder.add("dn", entry.getDn());
                for (final LdapAttribute attr : entry.getAttributes()) {
                    final JsonArrayBuilder arrayBuilder = getJsonArrayBuilder();
                    for (final String value : attr.getStringValues()) {
                        arrayBuilder.add(value);
                    }
                    objectBuilder.add(attr.getName(), arrayBuilder.build());
                }
                gen.write(PRINCIPAL_ENTRY_FIELD, objectBuilder.build());
            }
            final AccountState accountState = ((LdapPrincipal) principal).getAccountState();
            if (accountState != null) {
                final JsonObjectBuilder objectBuilder = getJsonObjectBuilder();
                if (accountState.getWarnings() != null) {
                    final JsonArrayBuilder warningsBuilder = getJsonArrayBuilder();
                    for (final AccountState.Warning warning : accountState.getWarnings()) {
                        final JsonObjectBuilder warningBuilder = getJsonObjectBuilder();
                        if (warning.getExpiration() != null) {
                            warningBuilder.add(
                                "exp", warning.getExpiration().format(DateTimeFormatter.ISO_ZONED_DATE_TIME));
                        }
                        warningBuilder.add("loginsRemaining", warning.getLoginsRemaining());
                        warningsBuilder.add(warningBuilder);
                    }
                    objectBuilder.add("warnings", warningsBuilder.build());
                }
                if (accountState.getErrors() != null) {
                    final JsonArrayBuilder errorsBuilder = getJsonArrayBuilder();
                    for (final AccountState.Error error : accountState.getErrors()) {
                        final JsonObjectBuilder errorBuilder = getJsonObjectBuilder();
                        errorBuilder.add("code", error.getCode());
                        errorBuilder.add("msg", error.getMessage());
                        errorsBuilder.add(errorBuilder);
                    }
                    objectBuilder.add("errors", errorsBuilder.build());
                }
                gen.write(PRINCIPAL_ACCOUNT_STATE_FIELD, objectBuilder.build());
            }
            gen.writeEnd();
        }
        final String result = sink.toString();
        assert result != null;
        return result;
    }
    
    /** {@inheritDoc} */
    public boolean supports(@Nonnull @NotEmpty final String value) {
        return JSON_PATTERN.matcher(value).matches();
    }

    /** {@inheritDoc} */
    @Nullable public LdapPrincipal deserialize(@Nonnull @NotEmpty final String value) throws IOException {
        
        try (final JsonReader reader = getJsonReader(new StringReader(value))) {
            
            final JsonStructure st = reader.read();
            if (!(st instanceof JsonObject)) {
                throw new IOException("Found invalid data structure while parsing LdapPrincipal");
            }
            
            final JsonObject obj = st.asJsonObject();
            final JsonString str = obj.getJsonString(PRINCIPAL_NAME_FIELD);
            if (str != null) {
                if (!Strings.isNullOrEmpty(str.getString())) {
                    LdapEntry entry = null;
                    final JsonObject jsonEntry = obj.getJsonObject(PRINCIPAL_ENTRY_FIELD);
                    if (jsonEntry != null) {
                        entry = new LdapEntry();
                        for (final Map.Entry<String, JsonValue> e : jsonEntry.entrySet()) {
                            if ("dn".equalsIgnoreCase(e.getKey())) {
                                entry.setDn(((JsonString) e.getValue()).getString());
                            } else {
                                final LdapAttribute attr = new LdapAttribute(e.getKey());
                                for (final JsonValue v : e.getValue().asJsonArray()) {
                                    attr.addStringValues(((JsonString) v).getString());
                                }
                                entry.addAttributes(attr);
                            }
                        }
                    }
                    AccountState accountState = null;
                    final JsonObject jsonAccountState = obj.getJsonObject(PRINCIPAL_ACCOUNT_STATE_FIELD);
                    if (jsonAccountState != null) {
                        final List<AccountState.Error> errors = new ArrayList<>();
                        final List<AccountState.Warning> warnings = new ArrayList<>();
                        for (final Map.Entry<String, JsonValue> e : jsonAccountState.entrySet()) {
                            if ("errors".equalsIgnoreCase(e.getKey())) {
                                for (final JsonValue v : e.getValue().asJsonArray()) {
                                    final JsonObject o = v.asJsonObject();
                                    errors.add(new DeserializedError(o.getInt("code"), o.getString("msg")));
                                }
                            } else if ("warnings".equalsIgnoreCase(e.getKey())) {
                                for (final JsonValue v : e.getValue().asJsonArray()) {
                                    final JsonObject o = v.asJsonObject();
                                    ZonedDateTime zdt = null;
                                    if (o.containsKey("exp")) {
                                        zdt = ZonedDateTime.parse(
                                            o.getString("exp"), DateTimeFormatter.ISO_ZONED_DATE_TIME);
                                    }
                                    int lr = -1;
                                    if (o.containsKey("loginsRemaining")) {
                                        lr = o.getInt("loginsRemaining");
                                    }
                                    warnings.add(new AccountState.DefaultWarning(zdt, lr));
                                }
                            }
                        }
                        accountState = new AccountState(
                            warnings.isEmpty() ? null : warnings.toArray(new AccountState.Warning[0]),
                            errors.isEmpty() ? null : errors.toArray(new AccountState.Error[0]));
                    }
                    return new LdapPrincipal(str.getString(), entry, accountState);
                }
                log.warn("Skipping null/empty LdapPrincipal");
            }
            return null;
        } catch (final JsonException e) {
            throw new IOException("Found invalid data structure while parsing LdapPrincipal", e);
        }
    }

    /**
     * Get a {@link JsonObjectBuilder} in a thread-safe manner.
     * 
     * @return  an object builder
     */
    @Nonnull private synchronized JsonObjectBuilder getJsonObjectBuilder() {
        final JsonObjectBuilder result = objectBuilderFactory.createObjectBuilder();
        assert result != null;
        return result;
    }

    /**
     * Get a {@link JsonArrayBuilder} in a thread-safe manner.
     * 
     * @return  an array builder
     */
    @Nonnull private synchronized JsonArrayBuilder getJsonArrayBuilder() {
        final JsonArrayBuilder result = objectBuilderFactory.createArrayBuilder();
        assert result != null;
        return result;
    }

    /** Error implementation that stores deserialized properties. */
    private record DeserializedError(int code, String message) implements AccountState.Error {

        @Override
        public int getCode() {
            return code;
        }

        @Override
        public String getMessage() {
            return message;
        }

        @Override
        public void throwSecurityException() throws LoginException {
            throw new UnsupportedOperationException("This method is not supported");
        }
    }
}
