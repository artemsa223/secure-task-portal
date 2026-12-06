package com.appsec.taskportal.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/*
 * v2 ADDITION - security event (audit) logging.
 *
 * Records authentication successes/failures, account lockouts, access
 * denials and security-relevant data changes to a dedicated logger
 * ("SECURITY_AUDIT"), written to logs/taskportal.log.
 *
 * Every value is neutralised before logging: CR, LF and TAB are replaced
 * so an attacker cannot forge extra log lines (log injection, CWE-117)
 * through a crafted username, and values are length-capped. Passwords and
 * session IDs are never passed to this class.
 */
@Component
public class SecurityAuditLogger {

    private static final Logger AUDIT = LoggerFactory.getLogger("SECURITY_AUDIT");
    private static final int MAX_LEN = 200;

    public void event(String type, String username, String detail) {
        AUDIT.info("event={} user={} detail={}", sanitize(type), sanitize(username), sanitize(detail));
    }

    public void warn(String type, String username, String detail) {
        AUDIT.warn("event={} user={} detail={}", sanitize(type), sanitize(username), sanitize(detail));
    }

    static String sanitize(String value) {
        if (value == null) {
            return "-";
        }
        String cleaned = value.replaceAll("[\\r\\n\\t]", "_");
        return cleaned.length() > MAX_LEN ? cleaned.substring(0, MAX_LEN) + "..." : cleaned;
    }
}
