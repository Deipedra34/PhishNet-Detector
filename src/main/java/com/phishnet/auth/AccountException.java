package com.phishnet.auth;

import com.phishnet.i18n.Messages;
import com.phishnet.i18n.Text;

/** An account change that can't be made, with a message that can be shown to the user. */
public final class AccountException extends Exception {

    private static final long serialVersionUID = 1L;

    /** What kind of problem it is. */
    public enum Kind {
        /** A value breaks the rules for it. */
        INVALID,
        /** The change clashes with an existing account. */
        CONFLICT,
        /** There is no such account. */
        NOT_FOUND
    }

    private final Kind kind;
    private final transient Text text;

    public AccountException(Kind kind, String messageKey, Object... args) {
        super(Text.of(messageKey, args).english());
        this.kind = kind;
        this.text = Text.of(messageKey, args);
    }

    public Kind kind() {
        return kind;
    }

    public Text text() {
        return text;
    }

    /** The message in the language of this run. */
    public String localized() {
        return text.in(Messages.current());
    }
}
