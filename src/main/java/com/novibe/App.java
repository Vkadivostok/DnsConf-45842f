package com.novibe;


import com.novibe.common.DnsTaskRunner;
import com.novibe.common.base_structures.DnsProfile;
import com.novibe.common.exception.ProcessException;
import com.novibe.common.util.EnvParser;
import com.novibe.common.util.Log;
import org.jspecify.annotations.NonNull;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;

import java.util.List;

import static java.util.Objects.nonNull;


public class App {

    public static void main(String[] args) {
        List<DnsProfile> dnsProfiles = EnvParser.parseProfiles();

        String commonsBasePackage = "com.novibe.common";
        commonContext = new AnnotationConfigApplicationContext(commonsBasePackage);
        boolean failed = false;

        for (DnsProfile dnsProfile : dnsProfiles) {
            AnnotationConfigApplicationContext currentContext = null;
            try {
                if (Boolean.parseBoolean(System.getenv("NEXTDNS_DRY_RUN")) && !"NEXTDNS".equals(dnsProfile.dnsProvider())) {
                    throw new ProcessException("Dry run is supported only for NextDNS; no changes made.");
                }
                currentContext = loadProfileContext(dnsProfile);

                DnsTaskRunner runner = currentContext.getBean(DnsTaskRunner.class);
                runner.run();

            } catch (ProcessException processException) {
                failed = true;
                Log.fail("Process Exception on profile " + dnsProfile.number());
                Log.fail(processException.getMessage());
            } catch (Exception exception) {
                failed = true;
                Log.fail("Unexpected exception on profile " + dnsProfile.number());
                exception.printStackTrace(System.out);
            } finally {
                if (nonNull(currentContext)) currentContext.close();
            }
        }
        if (failed) System.exit(1);
    }

    private static @NonNull AnnotationConfigApplicationContext loadProfileContext(DnsProfile dnsProfile) {
        String dnsBasePackage = switch (dnsProfile.dnsProvider()) {
            case "CLOUDFLARE" -> "com.novibe.dns.cloudflare";
            case "NEXTDNS" -> "com.novibe.dns.next_dns";
            default ->
                    throw new ProcessException("Unsupported DNS provider! Must be CLOUDFLARE or NEXTDNS. Was: " + dnsProfile.dnsProvider());

        };
        AnnotationConfigApplicationContext currentContext = new AnnotationConfigApplicationContext();
        currentContext.setParent(commonContext);
        currentContext.scan(dnsBasePackage);
        currentContext.registerBean("DnsProfile", DnsProfile.class, () -> dnsProfile);
        currentContext.refresh();
        return currentContext;
    }

    public static ApplicationContext commonContext;

}
