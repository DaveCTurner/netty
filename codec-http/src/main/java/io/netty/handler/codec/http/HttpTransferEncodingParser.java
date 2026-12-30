/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.codec.http;

import java.util.BitSet;
import java.util.List;

/**
 * A state machine that parses {@code Transfer-Encoding} header field values according to
 * <a href="https://datatracker.ietf.org/doc/html/rfc9112#section-6.1">RFC 9112, Section 6.1</a>:
 * <pre>
 * Transfer-Encoding  = #transfer-coding
 * transfer-coding    = token *( OWS ";" OWS transfer-parameter )
 * transfer-parameter = token BWS "=" BWS ( token / quoted-string )
 * </pre>
 * where {@code #} is the list syntax of
 * <a href="https://datatracker.ietf.org/doc/html/rfc9110#section-5.6.1">RFC 9110, Section 5.6.1</a> (empty list
 * elements are tolerated), {@code token} is one or more {@code tchar}, and {@code tchar} is any visible ASCII
 * character other than the delimiters {@code "(),/:;<=>?@[\]{}}. Commas and semicolons inside a
 * {@code quoted-string} do not separate list elements or parameters.
 * <p>
 * Each header field line is parsed separately, and the boundary between two field lines acts like a comma.
 * <p>
 * The {@code chunked} transfer coding is recognised (case-insensitively) with one state per character, named for
 * the part of the name matched so far. Once it has been seen it must be the last transfer coding and cannot have
 * parameters. Three terminal states have no transitions out of them, so once reached they are sticky:
 * {@code ChunkedWithParameters}, {@code ChunkedNotLast} (anything other than optional whitespace and empty list
 * elements follows {@code chunked}) and {@code Malformed} (any other syntax error). The caller inspects the final
 * state and decides how to treat each of them.
 */
final class HttpTransferEncodingParser {
    private static final int ELEMENT_START = 0;
    private static final int NAME_C = 1;
    private static final int NAME_CH = 2;
    private static final int NAME_CHU = 3;
    private static final int NAME_CHUN = 4;
    private static final int NAME_CHUNK = 5;
    private static final int NAME_CHUNKE = 6;
    private static final int NAME_CHUNKED = 7;
    private static final int NAME_CHUNKED_END = 8;
    private static final int NAME_OTHER = 9;
    private static final int CODING_END = 10;
    private static final int PARAM_NAME_START = 11;
    private static final int PARAM_NAME = 12;
    private static final int PARAM_NAME_END = 13;
    private static final int PARAM_VAL_START = 14;
    private static final int PARAM_VAL_TOKEN = 15;
    private static final int QUOTED = 16;
    private static final int QUOTED_ESCAPE = 17;
    private static final int CHUNKED_END = 18;
    private static final int CHUNKED_WITH_PARAMETERS = 19;
    private static final int CHUNKED_NOT_LAST = 20;
    private static final int MALFORMED = 21;

    private static final String NON_TCHAR = "\"(),/:;<=>?@[\\]{}";

    private static final class Match extends BitSet {
        private static final long serialVersionUID = 7313649845906126395L;
        private final int then;

        Match(int then) {
            super(256);
            this.then = then;
        }

        Match chars(String chars) {
            return chars(chars, true);
        }

        Match chars(String chars, boolean value) {
            for (int i = 0, len = chars.length(); i < len; i++) {
                set(chars.charAt(i), value);
            }
            return this;
        }

        Match range(int from, int to) {
            return range(from, to, true);
        }

        Match range(int from, int to, boolean value) {
            for (int i = from; i <= to; i++) {
                set(i, value);
            }
            return this;
        }
    }

    private enum State {
        ElementStart(
                new Match(NAME_C).chars("cC"),
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(ELEMENT_START).chars(" \t,")),
        NameC(
                new Match(NAME_CH).chars("hH"),
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        NameCh(
                new Match(NAME_CHU).chars("uU"),
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        NameChu(
                new Match(NAME_CHUN).chars("nN"),
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        NameChun(
                new Match(NAME_CHUNK).chars("kK"),
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        NameChunk(
                new Match(NAME_CHUNKE).chars("eE"),
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        NameChunke(
                new Match(NAME_CHUNKED).chars("dD"),
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        NameChunked(
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(NAME_CHUNKED_END).chars(" \t"),
                new Match(CHUNKED_END).chars(","),
                new Match(CHUNKED_WITH_PARAMETERS).chars(";")),
        NameChunkedEnd(
                new Match(NAME_CHUNKED_END).chars(" \t"),
                new Match(CHUNKED_END).chars(","),
                new Match(CHUNKED_WITH_PARAMETERS).chars(";")),
        NameOther(
                new Match(NAME_OTHER).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        CodingEnd(
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        ParamNameStart(
                new Match(PARAM_NAME_START).chars(" \t"),
                new Match(PARAM_NAME).range(0x21, 0x7E).chars(NON_TCHAR, false)),
        ParamName(
                new Match(PARAM_NAME).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(PARAM_NAME_END).chars(" \t"),
                new Match(PARAM_VAL_START).chars("=")),
        ParamNameEnd(
                new Match(PARAM_NAME_END).chars(" \t"),
                new Match(PARAM_VAL_START).chars("=")),
        ParamValStart(
                new Match(PARAM_VAL_START).chars(" \t"),
                new Match(QUOTED).chars("\""),
                new Match(PARAM_VAL_TOKEN).range(0x21, 0x7E).chars(NON_TCHAR, false)),
        ParamValToken(
                new Match(PARAM_VAL_TOKEN).range(0x21, 0x7E).chars(NON_TCHAR, false),
                new Match(CODING_END).chars(" \t"),
                new Match(ELEMENT_START).chars(","),
                new Match(PARAM_NAME_START).chars(";")),
        Quoted(
                new Match(QUOTED_ESCAPE).chars("\\"),
                new Match(CODING_END).chars("\""),
                new Match(QUOTED)
                        .chars("\t !")
                        .range(0x23, 0x5B)
                        .range(0x5D, 0x7E)
                        .range(0x80, 0xFF)),
        QuotedEscape(
                new Match(QUOTED)
                        .chars("\t ")
                        .range(0x21, 0x7E)
                        .range(0x80, 0xFF)),
        ChunkedEnd(
                new Match(CHUNKED_END).chars(" \t,"),
                new Match(CHUNKED_WITH_PARAMETERS).chars(";"),
                new Match(CHUNKED_NOT_LAST).range(0x21, 0x7E).chars(NON_TCHAR, false)),
        ChunkedWithParameters(),
        ChunkedNotLast(),
        Malformed();

        private final Match[] matches;

        State(Match... matches) {
            this.matches = matches;
        }

        State match(int value) {
            if (matches.length == 0) {
                // Terminal states are sticky.
                return this;
            }
            for (Match match : matches) {
                // Characters above 0xFF are never matched.
                if (match.get(value)) {
                    return STATES_BY_ORDINAL[match.then];
                }
            }
            return Malformed;
        }
    }

    private static final State[] STATES_BY_ORDINAL = State.values();

    private State state = State.ElementStart;

    /**
     * Parses all the given header field values.
     */
    static HttpTransferEncodingParser parse(List<String> fieldValues) {
        HttpTransferEncodingParser parser = new HttpTransferEncodingParser();
        for (int i = 0; i < fieldValues.size(); i++) {
            parser.process(fieldValues.get(i));
            parser.endOfField();
        }
        return parser;
    }

    /**
     * Whether some part of the value is not valid according to the grammar.
     */
    boolean isMalformed() {
        return state == State.Malformed;
    }

    /**
     * Whether a {@code chunked} transfer coding has parameters, which RFC 9112 does not define for it.
     */
    boolean isChunkedWithParameters() {
        return state == State.ChunkedWithParameters;
    }

    /**
     * Whether {@code chunked} is followed by another transfer coding or other content, but is required to be last.
     */
    boolean isChunkedNotLast() {
        return state == State.ChunkedNotLast;
    }

    /**
     * Whether the final transfer coding is {@code chunked}, without any errors.
     */
    boolean isChunked() {
        return state == State.ChunkedEnd;
    }

    void process(CharSequence value) {
        for (int i = 0, len = value.length(); i < len; i++) {
            state = state.match(value.charAt(i));
        }
    }

    void endOfField() {
        switch (state) {
            case Malformed:
            case ChunkedWithParameters:
            case ChunkedNotLast:
            case ChunkedEnd:
                break;
            case ParamNameStart:
            case ParamName:
            case ParamNameEnd:
            case ParamValStart:
            case Quoted:
            case QuotedEscape:
                state = State.Malformed;
                break;
            case NameChunked:
            case NameChunkedEnd:
                state = State.ChunkedEnd;
                break;
            default:
                // The boundary between field lines acts like a comma.
                state = State.ElementStart;
                break;
        }
    }
}
