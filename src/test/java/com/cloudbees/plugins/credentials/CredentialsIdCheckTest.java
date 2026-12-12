package com.cloudbees.plugins.credentials;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import hudson.model.Failure;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jvnet.hudson.test.Issue;

@Issue("JENKINS-75943")
class CredentialsIdCheckTest {

    @ParameterizedTest
    @ValueSource(strings = {"a", "valid-id", "valid_id", "valid.id", "Valid.ID-123_x", "...", ".hidden"})
    void acceptsValidIds(String id) {
        assertDoesNotThrow(() -> CredentialsStoreAction.checkId(id));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {".", "..", "illegal?id", "has space", " leading", "trailing ", "plus+id", "eq=id",
            "comma,id", "quote'id", "slash/id", "back\\slash", "colon:id", "at@id", "ünicode", "new\nline"})
    void rejectsInvalidIds(String id) {
        assertThrows(Failure.class, () -> CredentialsStoreAction.checkId(id));
    }
}
