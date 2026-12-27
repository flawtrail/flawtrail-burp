package com.flawtrail.burp.core;

import com.flawtrail.burp.api.Flawtrail;
import com.flawtrail.burp.api.Problem;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * What was sent, and what still has to be. Nothing of it is written to disk: what couldn't be
 * sent stays until Burp closes, and is tried again when Flawtrail answers.
 */
public final class Outbox {
    private static final int REMEMBERED = 100;

    /** Who Burp works for now. Null while nobody is connected. */
    interface Line {
        Job.Owner owner();

        Flawtrail flawtrail();

        void ended(Problem why);
    }

    private final Line line;
    private final Background background;
    private final Runnable changed;
    private final List<Job> jobs = new ArrayList<>();
    private final Map<Job, Boolean> running = new ConcurrentHashMap<>();

    Outbox(Line line, Background background, Runnable changed) {
        this.line = line;
        this.background = background;
        this.changed = changed;
    }

    /** `answered` hears it once: when it was sent, refused, or has to wait. It is called on another thread. */
    public void send(Job job, Consumer<Job> answered) {
        synchronized (jobs) {
            jobs.add(job);
            // Only what is done is forgotten.
            for (int i = 0; jobs.size() > REMEMBERED && i < jobs.size(); ) {
                if (jobs.get(i).state() == Job.State.SENT) jobs.remove(i);
                else i++;
            }
        }
        start(job, answered);
    }

    public void again(Job job) {
        if (job.state() == Job.State.WAITING || job.state() == Job.State.REFUSED) start(job, j -> {});
    }

    public void remove(Job job) {
        job.stop();
        synchronized (jobs) {
            jobs.remove(job);
        }
        changed.run();
    }

    /** The newest first. */
    public List<Job> jobs() {
        synchronized (jobs) {
            return new ArrayList<>(jobs).reversed();
        }
    }

    public long waiting() {
        return jobs().stream().filter(j -> j.state() == Job.State.WAITING).count();
    }

    /** Tries what waits, one after the other. */
    void retry() {
        for (Job job : jobs().reversed()) {
            if (job.state() == Job.State.WAITING && job.owner.equals(line.owner()) && !deliver(job)) return;
        }
    }

    private void start(Job job, Consumer<Job> answered) {
        job.is(Job.State.SENDING, "");
        changed.run();
        background.run(() -> {
            deliver(job);
            answered.accept(job);
        });
    }

    /** False: nobody answers, so the rest can wait too. */
    private boolean deliver(Job job) {
        if (job.isStopped()) return true;
        if (running.putIfAbsent(job, true) != null) return true;
        try {
            Flawtrail to = line.flawtrail();
            if (to == null) {
                job.is(Job.State.WAITING, "Burp isn't connected. It is sent when you connect again.");
                return false;
            }
            if (!job.owner.equals(line.owner())) {
                job.is(Job.State.WAITING, "It belongs to another connection: " + job.owner.address() + ".");
                return true;
            }
            job.is(Job.State.SENDING, job.said());
            changed.run();
            new Delivery(to).run(job);
            job.is(Job.State.SENT, job.finding == null ? "Proof added: " + job.proof.size() + "." : job.said());
            job.letGo();
            return true;
        } catch (Problem e) {
            if (e.kind() == Problem.Kind.NO) {
                job.is(Job.State.REFUSED, e.getMessage());
                return true;
            }
            job.is(Job.State.WAITING, e.getMessage());
            if (e.kind() == Problem.Kind.SIGNED_OUT) line.ended(e);
            return false;
        } finally {
            running.remove(job);
            changed.run();
        }
    }
}
