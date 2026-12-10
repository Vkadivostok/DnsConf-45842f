package com.novibe.dns.next_dns.service;

import com.novibe.common.data_sources.HostsOverrideListsLoader.BypassRoute;
import com.novibe.common.exception.ProcessException;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;
import org.junit.Test;
import java.util.List;
import java.util.stream.IntStream;
import static org.junit.Assert.*;

public class NextDnsRewriteServiceTest {
    private static final String OLD = "192.0.2.1";
    private static final String NEW = "192.0.2.2";
    private static List<RewriteDto> existing(int count) {
        return IntStream.range(0, count)
                .mapToObj(i -> new RewriteDto("id" + i, "old" + i + ".example", OLD)).toList();
    }

    @Test
    public void rejectsOverflowEvenWithUnmanagedExistingRules() {
        var p = NextDnsRewriteService.plan(existing(500), List.of(new BypassRoute(NEW, "new.example")), x -> false);
        assertEquals(501, p.finalCount());
        assertTrue(p.deleteIds().isEmpty());
        assertThrows(ProcessException.class, p::requireCapacity);
        assertThrows(ProcessException.class, () -> new NextDnsRewriteService(null, null).apply(p));
    }

    @Test
    public void replacementAtCapacityDoesNotRequireExtraSlot() {
        var p = NextDnsRewriteService.plan(existing(500), List.of(new BypassRoute(NEW, "old0.example")), x -> false);
        p.requireCapacity();
        assertEquals(500, p.finalCount());
        assertEquals(List.of("id0"), p.deleteIds());
        assertEquals(NEW, p.creates().get(0).ip());
    }

    @Test
    public void preservesMatchingAndUnmanagedEntriesAndDeduplicates() {
        var p = NextDnsRewriteService.plan(existing(2), List.of(
                new BypassRoute(OLD, "old0.example"), new BypassRoute(NEW, "old0.example"),
                new BypassRoute(NEW, "new.example"), new BypassRoute(OLD, "new.example")), x -> false);
        assertTrue(p.deleteIds().isEmpty());
        assertEquals(3, p.finalCount());
        assertEquals(1, p.creates().size());
        assertEquals(NEW, p.creates().get(0).ip());
    }

    @Test
    public void excludedDomainsAreNotReintroduced() {
        var p = NextDnsRewriteService.plan(existing(2), List.of(
                new BypassRoute(NEW, "old0.example"), new BypassRoute(NEW, "old2.example")), x -> x.startsWith("old0"));
        assertEquals(List.of("id0"), p.deleteIds());
        assertEquals("old2.example", p.creates().get(0).website());
        assertEquals(2, p.finalCount());
    }

    @Test
    public void auditCountsOnlyEqualNearestParentIncludingPlannedRules() {
        var original = List.of(
                new RewriteDto("id1", "example.com", OLD),
                new RewriteDto("id2", "child.example.com", OLD),
                new RewriteDto("id3", "edge.example.com", NEW),
                new RewriteDto("id4", "deep.edge.example.com", OLD),
                new RewriteDto("id5", "same.edge.example.com", NEW),
                new RewriteDto("id6", "different.example.net", OLD));
        var p = NextDnsRewriteService.plan(original,
                List.of(new BypassRoute(OLD, "planned.example.com")), x -> false);
        assertEquals(3L, NextDnsRewriteService.countSameAnswerDescendants(original, p));
        assertEquals(7, p.finalCount());
    }

    @Test
    public void auditDoesNotTreatMultiAnswerParentAsRedundant() {
        var original = List.of(
                new RewriteDto("id1", "example.com", OLD),
                new RewriteDto("id2", "example.com", NEW),
                new RewriteDto("id3", "child.example.com", OLD));
        var p = NextDnsRewriteService.plan(original,
                List.of(new BypassRoute(OLD, "unrelated.example.net")), x -> false);
        assertEquals(0L, NextDnsRewriteService.countSameAnswerDescendants(original, p));
    }

    @Test
    public void emptySourceIsRejected() {
        assertThrows(ProcessException.class,
                () -> NextDnsRewriteService.plan(existing(500), List.of(), x -> false));
    }
}