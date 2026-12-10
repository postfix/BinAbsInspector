package com.bai.util;

import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.config.Configuration;
import org.apache.logging.log4j.core.config.ConfigurationSource;
import org.apache.logging.log4j.core.config.xml.XmlConfiguration;

/**
 * Logging class.
 */
public class Logging {

    private static final String DEFAULT_LOGGER_NAME = "BinAbsInspector";
    private static final String CWE_LOGGER_NAME = "CWE";
    private static final String DEFAULT_CONFIG_FILE_PATH = "/log4j2_default.xml";
    private static final String DEBUG_CONFIG_FILE_PATH = "/log4j2_debug.xml";
    private static final String JSON_CONFIG_FILE_PATH = "/log4j2_json.xml";
    private static final String DEBUG_TAG = "[DEBUG] ";
    private static final String INFO_TAG = "[INFO] ";
    private static final String WARN_TAG = "[WARN] ";

    private static LoggerContext baiLoggerContext;
    private static Logger defaultLogger;
    private static Logger cweLogger;
    private static final Map<CWEReport, CWEReport> cweReportMap = new LinkedHashMap<>();
    private static final Map<CWEReport, CWEReport> unmodifiableCweReports =
            Collections.unmodifiableMap(cweReportMap);

    private static boolean isGuiMode() {
        return GlobalState.runSession == null
                && GlobalState.config != null
                && GlobalState.config.isGUI()
                && GlobalState.ghidraScript != null;
    }

    /**
     * Initialize the logging module using a dedicated {@link LoggerContext} without stopping
     * Ghidra's own Log4j2 context.
     * @return true if init success, false otherwise.
     */
    public static synchronized boolean init() {
        if (GlobalState.config != null && GlobalState.config.isGUI()) {
            return true;
        }
        String configPath = (GlobalState.config != null && GlobalState.config.isDebug())
                ? DEBUG_CONFIG_FILE_PATH : DEFAULT_CONFIG_FILE_PATH;
        configPath = (GlobalState.config != null && GlobalState.config.isOutputJson())
                ? JSON_CONFIG_FILE_PATH : configPath;
        try (InputStream in = Logging.class.getResourceAsStream(configPath)) {
            if (in == null) {
                System.err.println("Cannot locate logging config file: " + configPath);
                return false;
            }
            if (baiLoggerContext != null) {
                baiLoggerContext.stop();
            }
            LoggerContext context = new LoggerContext(DEFAULT_LOGGER_NAME);
            Configuration configuration = new XmlConfiguration(context, new ConfigurationSource(in));
            context.start(configuration);
            baiLoggerContext = context;
            defaultLogger = context.getLogger(DEFAULT_LOGGER_NAME);
            cweLogger = context.getLogger(CWE_LOGGER_NAME);
        } catch (IOException e) {
            System.err.println("Cannot locate logging config file: " + configPath);
            return false;
        }
        return true;
    }

    /**
     * Get an unmodifiable view of all deduplicated CWE reports.
     * @return unmodifiable map of all CWE reports.
     */
    public static synchronized Map<CWEReport, CWEReport> getCWEReports() {
        return unmodifiableCweReports;
    }

    /**
     * Clear all cwe reports.
     */
    public static synchronized void resetReports() {
        cweReportMap.clear();
    }

    /**
     * Generate an error log.
     * @param msg the log message.
     */
    public static void error(String msg) {
        if (isGuiMode()) {
            GlobalState.ghidraScript.printerr(msg + "\n");
        } else if (defaultLogger != null) {
            defaultLogger.error(msg);
        } else {
            System.err.println("[ERROR] " + msg);
        }
    }

    /**
     * Generate a warning log.
     * @param msg the log message.
     */
    public static void warn(String msg) {
        if (isGuiMode()) {
            GlobalState.ghidraScript.println(WARN_TAG + msg);
        } else if (defaultLogger != null) {
            defaultLogger.warn(msg);
        } else {
            System.err.println(WARN_TAG + msg);
        }
    }

    /**
     * Generate an info log.
     * @param msg the log message.
     */
    public static void info(String msg) {
        if (isGuiMode()) {
            GlobalState.ghidraScript.println(INFO_TAG + msg);
        } else if (defaultLogger != null) {
            defaultLogger.info(msg);
        }
    }

    /**
     * Generate a debug log.
     * @param msg the debug log.
     */
    public static void debug(String msg) {
        if (isGuiMode()) {
            if (GlobalState.config.isDebug()) {
                GlobalState.ghidraScript.println(DEBUG_TAG + msg);
            }
        } else if (defaultLogger != null) {
            defaultLogger.debug(msg);
        }
    }

    /**
     * Emit a cwe report.
     * @param cweReport the cwe report.
     */
    public static synchronized void report(CWEReport cweReport) {
        if (cweReport == null) {
            return;
        }
        if (!cweReportMap.containsKey(cweReport)) {
            if (isGuiMode()) {
                GlobalState.ghidraScript.println(WARN_TAG + cweReport.toString());
            } else if (cweLogger != null) {
                cweLogger.warn(cweReport);
            }
            cweReportMap.put(cweReport, cweReport);
        } else {
            if (isGuiMode()) {
                if (GlobalState.config.isDebug()) {
                    GlobalState.ghidraScript.println("Already reported! " + cweReport.toString());
                }
            } else if (cweLogger != null) {
                cweLogger.debug("Already reported! " + cweReport);
            }
        }
    }
}
