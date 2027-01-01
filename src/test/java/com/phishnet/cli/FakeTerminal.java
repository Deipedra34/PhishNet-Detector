package com.phishnet.cli;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/** Answers prompts from a fixed list, then reports end of input. */
final class FakeTerminal implements AdminSetup.Terminal {

    private final Deque<String> answers;
    /** Which prompts hid what was typed, in order. */
    final List<Boolean> masked = new ArrayList<>();

    FakeTerminal(String... answers) {
        this.answers = new ArrayDeque<>(List.of(answers));
    }

    @Override
    public String readLine(String prompt) {
        masked.add(false);
        return answers.poll();
    }

    @Override
    public char[] readPassword(String prompt) {
        masked.add(true);
        String answer = answers.poll();
        return answer == null ? null : answer.toCharArray();
    }
}
