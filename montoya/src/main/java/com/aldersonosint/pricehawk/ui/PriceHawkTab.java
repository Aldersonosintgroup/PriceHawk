package com.aldersonosint.pricehawk.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.aldersonosint.pricehawk.attacks.RaceConditionTester;
import com.aldersonosint.pricehawk.attacks.RaceConditionTester.Result;
import com.aldersonosint.pricehawk.attacks.RaceConditionTester.Summary;
import com.aldersonosint.pricehawk.scanner.PriceHawkScanCheck;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.net.URI;
import java.util.List;
import java.util.Vector;
import java.util.concurrent.ExecutorService;

public class PriceHawkTab {

    private final MontoyaApi api;
    private final ExecutorService pool;
    private final PriceHawkScanCheck scanner;
    private final RaceConditionTester raceTester;

    // Scanner panel widgets
    private JTextField urlField;
    private JComboBox<String> methodBox;
    private JTextArea headersArea;
    private JTextArea bodyArea;
    private JLabel statusLabel;
    private DefaultTableModel findingsModel;
    private JTable findingsTable;
    private JTextArea detailArea;

    // Race condition panel widgets
    private JTextField raceUrlField;
    private JComboBox<String> raceMethodBox;
    private JTextArea raceHeadersArea;
    private JTextArea raceBodyArea;
    private JSpinner raceThreadsSpinner;
    private JLabel raceStatusLabel;
    private DefaultTableModel raceModel;
    private JTextArea raceSummaryArea;

    private final JPanel panel;

    public PriceHawkTab(MontoyaApi api, ExecutorService pool) {
        this.api        = api;
        this.pool       = pool;
        this.scanner    = new PriceHawkScanCheck(api, pool);
        this.raceTester = new RaceConditionTester(api);
        this.panel      = buildPanel();
    }

    public String caption() { return "PriceHawk"; }

    public Component uiComponent() { return panel; }

    private JPanel buildPanel() {
        JPanel outer = new JPanel(new BorderLayout());
        outer.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JLabel title    = new JLabel("PriceHawk v2.0  --  Price Manipulation Scanner");
        JLabel subtitle = new JLabel("Alderson OSINT Group LLC  |  CAGE 14AE3  |  Race Conditions, GraphQL, JWT Tamper, Mass Assignment");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 15f));
        subtitle.setFont(subtitle.getFont().deriveFont(Font.ITALIC, 11f));
        subtitle.setForeground(new Color(100, 100, 100));
        JPanel hdr = new JPanel();
        hdr.setLayout(new BoxLayout(hdr, BoxLayout.Y_AXIS));
        hdr.add(title);
        hdr.add(subtitle);
        hdr.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));
        outer.add(hdr, BorderLayout.NORTH);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Scanner",        buildScannerPanel());
        tabs.addTab("Race Condition", buildRacePanel());
        tabs.addTab("How to Use",     buildHelpPanel());

        outer.add(tabs, BorderLayout.CENTER);
        return outer;
    }

    // -----------------------------------------------------------------------
    // SCANNER PANEL
    // -----------------------------------------------------------------------

    private JPanel buildScannerPanel() {
        urlField = new JTextField("https://");
        urlField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        methodBox = new JComboBox<>(new String[]{"POST", "GET", "PUT", "PATCH"});

        JPanel methodRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        methodRow.add(new JLabel("Method: "));
        methodRow.add(methodBox);

        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        top.add(new JLabel("Target URL"));
        top.add(urlField);
        top.add(Box.createVerticalStrut(4));
        top.add(methodRow);

        headersArea = new JTextArea(4, 40);
        headersArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        headersArea.setText("Content-Type: application/json\nAuthorization: Bearer ");
        JScrollPane hdrScroll = new JScrollPane(headersArea);
        hdrScroll.setBorder(BorderFactory.createTitledBorder("Headers (one per line)"));

        bodyArea = new JTextArea(14, 40);
        bodyArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        bodyArea.setText("{\n  \"price\": 29.99,\n  \"quantity\": 1,\n  \"currency\": \"USD\"\n}");
        JScrollPane bodyScroll = new JScrollPane(bodyArea);
        bodyScroll.setBorder(BorderFactory.createTitledBorder("Request Body"));

        JButton scanBtn = new JButton("Scan for Price Manipulation");
        scanBtn.setFont(scanBtn.getFont().deriveFont(Font.BOLD, 12f));
        scanBtn.setBackground(new Color(33, 33, 33));
        scanBtn.setForeground(Color.WHITE);
        scanBtn.addActionListener(e -> runScan());

        JButton clearBtn = new JButton("Clear Results");
        clearBtn.addActionListener(e -> clearFindings());

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        btnRow.add(scanBtn);
        btnRow.add(clearBtn);

        statusLabel = new JLabel("Ready.");
        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.ITALIC, 11f));
        statusLabel.setForeground(new Color(80, 80, 80));

        JPanel leftInner = new JPanel(new BorderLayout(0, 6));
        leftInner.add(top, BorderLayout.NORTH);
        leftInner.add(hdrScroll, BorderLayout.CENTER);

        JPanel bodySec = new JPanel(new BorderLayout(0, 4));
        bodySec.add(bodyScroll, BorderLayout.CENTER);
        bodySec.add(btnRow, BorderLayout.SOUTH);
        leftInner.add(bodySec, BorderLayout.SOUTH);

        JPanel leftWrap = new JPanel(new BorderLayout(0, 4));
        leftWrap.add(leftInner, BorderLayout.CENTER);
        leftWrap.add(statusLabel, BorderLayout.SOUTH);

        String[] cols = {"Severity", "Test ID", "Parameter", "Detail"};
        findingsModel = new DefaultTableModel(cols, 0);
        findingsTable = new JTable(findingsModel);
        findingsTable.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        findingsTable.setRowHeight(22);
        findingsTable.getColumnModel().getColumn(0).setPreferredWidth(80);
        findingsTable.getColumnModel().getColumn(1).setPreferredWidth(90);
        findingsTable.getColumnModel().getColumn(2).setPreferredWidth(120);
        findingsTable.getColumnModel().getColumn(3).setPreferredWidth(450);
        findingsTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        JScrollPane tblScroll = new JScrollPane(findingsTable);
        tblScroll.setBorder(BorderFactory.createTitledBorder("Findings"));

        detailArea = new JTextArea(6, 40);
        detailArea.setEditable(false);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        JScrollPane detailScroll = new JScrollPane(detailArea);
        detailScroll.setBorder(BorderFactory.createTitledBorder("Detail"));

        findingsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int row = findingsTable.getSelectedRow();
                if (row >= 0 && row < findingsModel.getRowCount()) {
                    detailArea.setText(String.valueOf(findingsModel.getValueAt(row, 3)));
                    detailArea.setCaretPosition(0);
                }
            }
        });

        JSplitPane rightSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tblScroll, detailScroll);
        rightSplit.setDividerLocation(300);
        rightSplit.setResizeWeight(0.7);

        JSplitPane main = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftWrap, rightSplit);
        main.setDividerLocation(420);
        main.setResizeWeight(0.38);

        JPanel panel = new JPanel(new BorderLayout());
        panel.add(main, BorderLayout.CENTER);
        return panel;
    }

    private void runScan() {
        pool.submit(() -> {
            String url    = urlField.getText().trim();
            String method = (String) methodBox.getSelectedItem();
            String body   = bodyArea.getText().trim();
            String rawHdr = headersArea.getText().trim();

            if (url.isEmpty() || url.equals("https://")) {
                setStatus("Enter a target URL first.", new Color(211, 47, 47));
                return;
            }

            setStatus("Building request...", new Color(33, 33, 33));
            clearFindings();

            try {
                HttpRequest request = buildRequest(method, url, rawHdr, body);
                HttpRequestResponse baseline = api.http().sendRequest(request);
                HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(request, baseline.response());

                setStatus("Scanning...", new Color(33, 33, 33));

                List<AuditIssue> issues = scanner.fullScan(rr);

                for (AuditIssue issue : issues) {
                    addFinding(
                        issue.severity().name(),
                        extractTestId(issue.name()),
                        extractParam(issue.name()),
                        issue.detail()
                    );
                }

                Color c = issues.isEmpty() ? new Color(56, 142, 60) : new Color(211, 47, 47);
                setStatus("Done -- " + issues.size() + " finding(s)", c);

            } catch (Exception ex) {
                setStatus("Error: " + ex.getMessage(), new Color(211, 47, 47));
                api.logging().logToError("UI scan error: " + ex.getMessage());
            }
        });
    }

    // -----------------------------------------------------------------------
    // RACE CONDITION PANEL
    // -----------------------------------------------------------------------

    private JPanel buildRacePanel() {
        raceUrlField = new JTextField("https://");
        raceUrlField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        raceMethodBox = new JComboBox<>(new String[]{"POST", "GET", "PUT", "PATCH"});
        raceThreadsSpinner = new JSpinner(new SpinnerNumberModel(20, 2, 50, 1));

        JPanel optRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        JPanel mRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        mRow.add(new JLabel("Method:"));
        mRow.add(raceMethodBox);
        JPanel tRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        tRow.add(new JLabel("Threads (2-50):"));
        tRow.add(raceThreadsSpinner);
        optRow.add(mRow);
        optRow.add(tRow);

        raceHeadersArea = new JTextArea(4, 40);
        raceHeadersArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        raceHeadersArea.setText("Content-Type: application/json\nAuthorization: Bearer ");
        JScrollPane hdrScroll = new JScrollPane(raceHeadersArea);
        hdrScroll.setBorder(BorderFactory.createTitledBorder("Headers"));

        raceBodyArea = new JTextArea(12, 40);
        raceBodyArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        raceBodyArea.setText("{\n  \"ticket_id\": 1,\n  \"quantity\": 1,\n  \"coupon\": \"SAVE50\"\n}");
        JScrollPane bodyScroll = new JScrollPane(raceBodyArea);
        bodyScroll.setBorder(BorderFactory.createTitledBorder("Request Body (identical across all threads)"));

        JButton fireBtn = new JButton("Fire Race Condition Test");
        fireBtn.setFont(fireBtn.getFont().deriveFont(Font.BOLD, 12f));
        fireBtn.setBackground(new Color(183, 28, 28));
        fireBtn.setForeground(Color.WHITE);
        fireBtn.addActionListener(e -> runRaceTest());

        JButton clearBtn = new JButton("Clear");
        clearBtn.addActionListener(e -> clearRace());

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        btnRow.add(fireBtn);
        btnRow.add(clearBtn);

        raceStatusLabel = new JLabel("Ready. Configure the checkout request and click Fire.");
        raceStatusLabel.setFont(raceStatusLabel.getFont().deriveFont(Font.ITALIC, 11f));
        raceStatusLabel.setForeground(new Color(80, 80, 80));

        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        JPanel urlRow = new JPanel(new BorderLayout(4, 0));
        urlRow.add(new JLabel("URL: "), BorderLayout.WEST);
        urlRow.add(raceUrlField, BorderLayout.CENTER);
        top.add(urlRow);
        top.add(Box.createVerticalStrut(4));
        top.add(optRow);

        JPanel leftInner = new JPanel(new BorderLayout(0, 6));
        leftInner.add(top, BorderLayout.NORTH);
        leftInner.add(hdrScroll, BorderLayout.CENTER);
        leftInner.add(bodyScroll, BorderLayout.SOUTH);

        JPanel leftWrap = new JPanel(new BorderLayout(0, 4));
        leftWrap.add(leftInner, BorderLayout.CENTER);
        leftWrap.add(btnRow, BorderLayout.SOUTH);

        String[] cols = {"Thread", "Status", "Time(ms)", "Success?", "Body Excerpt"};
        raceModel = new DefaultTableModel(cols, 0);
        JTable raceTable = new JTable(raceModel);
        raceTable.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        raceTable.setRowHeight(22);
        raceTable.getColumnModel().getColumn(0).setPreferredWidth(60);
        raceTable.getColumnModel().getColumn(1).setPreferredWidth(60);
        raceTable.getColumnModel().getColumn(2).setPreferredWidth(70);
        raceTable.getColumnModel().getColumn(3).setPreferredWidth(70);
        raceTable.getColumnModel().getColumn(4).setPreferredWidth(400);
        raceTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        JScrollPane tblScroll = new JScrollPane(raceTable);
        tblScroll.setBorder(BorderFactory.createTitledBorder("Results"));

        raceSummaryArea = new JTextArea(6, 40);
        raceSummaryArea.setEditable(false);
        raceSummaryArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        raceSummaryArea.setLineWrap(true);
        raceSummaryArea.setWrapStyleWord(true);
        JScrollPane summaryScroll = new JScrollPane(raceSummaryArea);
        summaryScroll.setBorder(BorderFactory.createTitledBorder("Analysis"));

        JSplitPane rightSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tblScroll, summaryScroll);
        rightSplit.setDividerLocation(280);
        rightSplit.setResizeWeight(0.75);

        JSplitPane main = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftWrap, rightSplit);
        main.setDividerLocation(420);
        main.setResizeWeight(0.38);

        JLabel raceTitle = new JLabel("Race Condition Tester -- Concurrent Checkout Attack");
        raceTitle.setFont(raceTitle.getFont().deriveFont(Font.BOLD, 14f));
        JLabel raceSub = new JLabel("Fire N requests simultaneously to detect TOCTOU / concurrent checkout bugs");
        raceSub.setFont(raceSub.getFont().deriveFont(Font.ITALIC, 11f));
        raceSub.setForeground(new Color(100, 100, 100));
        JPanel titleBox = new JPanel();
        titleBox.setLayout(new BoxLayout(titleBox, BoxLayout.Y_AXIS));
        titleBox.add(raceTitle);
        titleBox.add(raceSub);
        titleBox.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));

        JPanel outer = new JPanel(new BorderLayout());
        outer.add(titleBox, BorderLayout.NORTH);
        outer.add(main, BorderLayout.CENTER);
        outer.add(raceStatusLabel, BorderLayout.SOUTH);
        return outer;
    }

    private void runRaceTest() {
        pool.submit(() -> {
            String url    = raceUrlField.getText().trim();
            String method = (String) raceMethodBox.getSelectedItem();
            String body   = raceBodyArea.getText().trim();
            String rawHdr = raceHeadersArea.getText().trim();
            int threads   = (Integer) raceThreadsSpinner.getValue();

            if (url.isEmpty() || url.equals("https://")) {
                setRaceStatus("Enter a target URL first.", new Color(211, 47, 47));
                return;
            }

            clearRace();
            setRaceStatus("Firing " + threads + " threads...", new Color(33, 33, 33));

            try {
                HttpRequest request = buildRequest(method, url, rawHdr, body);
                List<Result> results = raceTester.fire(request, threads);

                SwingUtilities.invokeLater(() -> {
                    for (Result r : results) {
                        Vector<Object> row = new Vector<>();
                        row.add(r.thread);
                        row.add(r.status);
                        row.add(r.ms);
                        row.add(r.success ? "YES" : "no");
                        row.add(r.error != null ? "ERROR: " + r.error : r.excerpt);
                        raceModel.addRow(row);
                    }
                });

                Summary summary = RaceConditionTester.summarize(results);
                String summaryText = String.format(
                    "Total threads: %d\nSucceeded: %d\nErrors: %d\nAvg response: %d ms\n\n" +
                    "Verdict: %s\n\n%s",
                    summary.total, summary.succeeded, summary.errors, summary.avgMs,
                    summary.verdict, summary.detail);

                SwingUtilities.invokeLater(() -> {
                    raceSummaryArea.setText(summaryText);
                    raceSummaryArea.setCaretPosition(0);
                });

                Color c = summary.succeeded > 1 ? new Color(211, 47, 47) : new Color(56, 142, 60);
                setRaceStatus(summary.succeeded + "/" + threads + " threads returned success", c);

            } catch (Exception ex) {
                setRaceStatus("Error: " + ex.getMessage(), new Color(211, 47, 47));
                api.logging().logToError("Race test error: " + ex.getMessage());
            }
        });
    }

    // -----------------------------------------------------------------------
    // HELP PANEL
    // -----------------------------------------------------------------------

    private JScrollPane buildHelpPanel() {
        String text =
            "PRICEHAWK v2.0 -- HOW TO USE\n" +
            "==============================\n" +
            "Alderson OSINT Group LLC | CAGE 14AE3\n\n" +
            "SCANNER TAB\n" +
            "-----------\n" +
            "1. Browse target in Burp's built-in browser\n" +
            "2. Find the POST /api/checkout or /api/orders request in Proxy History\n" +
            "3. Right-click -> PriceHawk: Scan Request\n" +
            "   -- OR -- paste URL + body into Scanner tab and click Scan\n\n" +
            "Tests run automatically:\n" +
            "  - Negative values (price=-1)\n" +
            "  - Zero price bypass (price=0)\n" +
            "  - Integer overflow (quantity=2147483648)\n" +
            "  - Type confusion (price=\"free\", null, false)\n" +
            "  - Currency swap (USD->JPY, USD->VND)\n" +
            "  - Coupon abuse (discount=-100, discount=9999999)\n" +
            "  - GraphQL variables (auto-detected)\n" +
            "  - JWT claim tampering (Authorization: Bearer)\n" +
            "  - Mass assignment (total_override, admin_price, is_free...)\n\n" +
            "RACE CONDITION TAB\n" +
            "------------------\n" +
            "Fires N requests simultaneously to detect TOCTOU bugs.\n" +
            "If >1 thread returns a success indicator, a race condition\n" +
            "may exist. Best targets: coupon redemption, ticket reservation,\n" +
            "one-time offer checkout.\n\n" +
            "RIGHT-CLICK INTEGRATION\n" +
            "-----------------------\n" +
            "Right-click any request in Proxy History, Target Site Map,\n" +
            "or Repeater -> PriceHawk: Scan Request\n" +
            "Findings appear in Target -> Issues.\n\n" +
            "BCHECKS\n" +
            "-------\n" +
            "Import .bcheck files from the bchecks/ folder:\n" +
            "  Extensions -> BChecks -> Import\n" +
            "These run passively as you browse.\n\n" +
            "SEVERITY GUIDE\n" +
            "--------------\n" +
            "  HIGH     : Negative value, overflow, JWT sig bypass, mass assign\n" +
            "  MEDIUM   : Type confusion, ambiguous acceptance\n" +
            "  Confirmed: Success indicator in manipulated response\n" +
            "  Tentative: Server did not reject -- manual verification needed\n";

        JTextArea area = new JTextArea(text);
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setMargin(new Insets(12, 16, 12, 16));
        area.setBackground(new Color(250, 250, 250));
        JScrollPane scroll = new JScrollPane(area);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        return scroll;
    }

    // -----------------------------------------------------------------------
    // SHARED REQUEST BUILDER
    // -----------------------------------------------------------------------

    private HttpRequest buildRequest(String method, String url, String rawHeaders, String body) throws Exception {
        URI uri     = new URI(url);
        boolean tls = "https".equalsIgnoreCase(uri.getScheme());
        int port    = uri.getPort() != -1 ? uri.getPort() : (tls ? 443 : 80);
        String path = uri.getPath().isEmpty() ? "/" : uri.getPath();
        if (uri.getQuery() != null) path += "?" + uri.getQuery();

        HttpService service = HttpService.httpService(uri.getHost(), port, tls);

        StringBuilder raw = new StringBuilder();
        raw.append(method).append(" ").append(path).append(" HTTP/1.1\r\n");
        raw.append("Host: ").append(uri.getHost()).append("\r\n");

        for (String line : rawHeaders.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && trimmed.contains(":")) {
                raw.append(trimmed).append("\r\n");
            }
        }

        if (!body.isEmpty()) {
            raw.append("Content-Length: ").append(body.length()).append("\r\n");
        }
        raw.append("\r\n");
        if (!body.isEmpty()) raw.append(body);

        return HttpRequest.httpRequest(service, raw.toString());
    }

    // -----------------------------------------------------------------------
    // HELPERS
    // -----------------------------------------------------------------------

    private void addFinding(String severity, String testId, String param, String detail) {
        SwingUtilities.invokeLater(() -> {
            Vector<Object> row = new Vector<>();
            row.add(severity);
            row.add(testId);
            row.add(param);
            row.add(detail);
            findingsModel.addRow(row);
            int idx = findingsModel.getRowCount() - 1;
            findingsTable.setRowSelectionInterval(idx, idx);
        });
    }

    private void clearFindings() {
        SwingUtilities.invokeLater(() -> {
            while (findingsModel.getRowCount() > 0) findingsModel.removeRow(0);
            detailArea.setText("");
        });
    }

    private void clearRace() {
        SwingUtilities.invokeLater(() -> {
            while (raceModel.getRowCount() > 0) raceModel.removeRow(0);
            raceSummaryArea.setText("");
        });
    }

    private void setStatus(String msg, Color color) {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText(msg);
            statusLabel.setForeground(color != null ? color : new Color(80, 80, 80));
        });
    }

    private void setRaceStatus(String msg, Color color) {
        SwingUtilities.invokeLater(() -> {
            raceStatusLabel.setText(msg);
            raceStatusLabel.setForeground(color != null ? color : new Color(80, 80, 80));
        });
    }

    private String extractTestId(String issueName) {
        if (issueName.contains(":")) {
            String after = issueName.split(":")[1].trim();
            int lb = after.indexOf(" [");
            return lb >= 0 ? after.substring(0, lb) : after;
        }
        return issueName;
    }

    private String extractParam(String issueName) {
        int lb = issueName.indexOf('[');
        int rb = issueName.indexOf(']');
        return (lb >= 0 && rb > lb) ? issueName.substring(lb + 1, rb) : "";
    }
}
