package com.flawtrail.burp.core;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.Flawtrail;
import com.flawtrail.burp.api.Problem;
import com.flawtrail.burp.api.Proof;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/** Brings one job to Flawtrail, from where it stopped the last time. */
final class Delivery {
    private final Flawtrail flawtrail;

    Delivery(Flawtrail flawtrail) {
        this.flawtrail = flawtrail;
    }

    void run(Job job) throws Problem {
        try {
            if (job.findingId == null) make(job);
            boolean targetsLeft = job.finding == null && !job.targets.isEmpty();
            while (job.done < job.proof.size() && !job.isStopped()) {
                add(job, targetsLeft ? job.targets : List.of());
                targetsLeft = false;
            }
            job.unsure = false;
        } catch (Problem e) {
            job.unsure |= e.unsure();
            throw e;
        }
    }

    private void make(Job job) throws Problem {
        List<Proof> first = part(job);
        if (job.unsure) {
            Optional<Engagement.Known> there = flawtrail.engagement(job.engagementId).finding(job.finding.fingerprint());
            if (there.isPresent() && flawtrail.has(there.get().id()).targets().containsAll(job.finding.targetsAsSent())) {
                // It arrived, and only the answer got lost.
                job.findingId = there.get().id();
                job.is(there.get().ref(), false);
                job.is(Job.State.SENDING, "It arrived" + (there.get().ref().isEmpty() ? "." : " as " + there.get().ref() + "."));
                job.done = first.size();
                job.unsure = false;
                return;
            }
        }
        Flawtrail.Sent sent = flawtrail.submit(job.engagementId, job.finding, first);
        job.findingId = sent.findingId();
        job.done = first.size();
        job.unsure = false;
        job.is(sent.ref(), sent.there());
        job.is(Job.State.SENDING, !sent.there() ? sent.message() : sent.ref().isEmpty() ? "Added to the one that waits in triage." : "Added to " + sent.ref() + ".");
    }

    private void add(Job job, List<String> targets) throws Problem {
        List<Proof> next = part(job);
        if (job.before == null || job.unsure) {
            Flawtrail.Has has = flawtrail.has(job.findingId);
            if (job.before == null) job.before = has.proof().stream().map(Flawtrail.Has.Piece::id).collect(Collectors.toCollection(Job::set));
            else {
                List<String> fresh = new ArrayList<>(has.proof().stream().filter(p -> !job.before.contains(p.id())).map(p -> p.caption().strip()).toList());
                // A call arrives as a whole or not at all. Colleagues may have added something too.
                if (job.proof.subList(startOf(job), job.done + next.size()).stream().allMatch(p -> fresh.remove(p.captionAsSent()))) {
                    job.done += next.size();
                    job.unsure = false;
                    return;
                }
            }
        }
        flawtrail.addProof(job.findingId, next, targets);
        job.done += next.size();
        job.unsure = false;
    }

    /** Proof that went along with the finding itself isn't new to it. */
    private static int startOf(Job job) {
        return job.finding == null ? 0 : Math.min(job.proof.size(), Proof.IN_ONE_CALL);
    }

    private static List<Proof> part(Job job) {
        return List.copyOf(job.proof.subList(job.done, Math.min(job.proof.size(), job.done + Proof.IN_ONE_CALL)));
    }
}
