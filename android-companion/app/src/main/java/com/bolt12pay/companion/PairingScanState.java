package com.bolt12pay.companion;

/** One result per foreground scanner session, without storing scanned credentials. */
final class PairingScanState {
    enum Kind { IGNORED, INVALID, READY }
    static final class Decision {
        final Kind kind;
        final String content;
        final long generation;
        Decision(Kind kind, String content, long generation) {
            this.kind=kind;this.content=content;this.generation=generation;
        }
    }
    private long generation;
    private boolean active, claimed, complete, invalidReported;

    synchronized long resume() {
        generation++;
        active=!complete;claimed=false;invalidReported=false;
        return generation;
    }

    synchronized void pause() { active=false;claimed=false;generation++; }
    synchronized boolean current(long token) { return active && !complete && token==generation; }
    synchronized boolean accepting(long token) { return current(token) && !claimed; }

    synchronized Decision offer(String content, long token) {
        if (!accepting(token)) return new Decision(Kind.IGNORED,null,token);
        if (PairingLink.parse(content)==null) {
            if (invalidReported) return new Decision(Kind.IGNORED,null,token);
            invalidReported=true;
            return new Decision(Kind.INVALID,null,token);
        }
        claimed=true;
        return new Decision(Kind.READY,content,token);
    }

    synchronized boolean deliver(Decision decision) {
        if (decision==null || decision.kind!=Kind.READY || !claimed || !current(decision.generation)) return false;
        complete=true;active=false;generation++;
        return true;
    }
}
