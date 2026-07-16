(function () {
  const { createElement: h, useEffect, useMemo, useState } = React;
  const root = ReactDOM.createRoot(document.getElementById("root"));

  const questionIcons = {
    firewall_installed: "bi-bricks",
    antivirus_installed: "bi-bug",
    mfa_enabled: "bi-fingerprint",
    backup_available: "bi-database-check",
    patch_management: "bi-arrow-repeat",
    data_encryption: "bi-lock",
    employee_training: "bi-mortarboard",
    incident_response: "bi-life-preserver",
    network_segmentation: "bi-diagram-3",
  };

  const riskCopy = {
    Low: {
      tone: "Stable posture",
      summary: "Security controls are mostly active. Keep monitoring and testing.",
      icon: "bi-shield-check",
    },
    Medium: {
      tone: "Needs improvement",
      summary: "Several gaps are visible. Prioritize identity, patching, and recovery.",
      icon: "bi-shield-exclamation",
    },
    High: {
      tone: "Critical exposure",
      summary: "Important controls are missing. Immediate remediation is recommended.",
      icon: "bi-shield-fill-exclamation",
    },
  };

  const threatFeed = [
    {
      title: "Phishing Attack",
      severity: "High",
      detail: "Fake credential portal detected against student email users.",
      icon: "bi-envelope-exclamation",
    },
    {
      title: "Ransomware Alert",
      severity: "Critical",
      detail: "Backup and endpoint protection should be verified immediately.",
      icon: "bi-lock-fill",
    },
    {
      title: "Data Breach Risk",
      severity: "Medium",
      detail: "Unencrypted sensitive records increase exposure during incidents.",
      icon: "bi-database-exclamation",
    },
  ];

  const heatMapAreas = [
    { area: "HR", risk: "High", reason: "Phishing and personal data exposure" },
    { area: "Finance", risk: "Medium", reason: "Payment data and invoice fraud risk" },
    { area: "IT", risk: "Low", reason: "Better control coverage and monitoring" },
    { area: "Student Lab", risk: "Medium", reason: "Shared systems need patch checks" },
  ];

  const api = {
    async get(path) {
      const response = await fetch(path);
      return handleResponse(response);
    },
    async post(path, body) {
      const response = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body || {}),
      });
      return handleResponse(response);
    },
  };

  function handleResponse(response) {
    return response.json().then((data) => {
      if (!response.ok) {
        const error = new Error(data.message || "Request failed");
        error.status = response.status;
        throw error;
      }
      return data;
    });
  }

  function App() {
    const [config, setConfig] = useState({ questions: [], recommendations: {}, user: null });
    const [user, setUser] = useState(null);
    const [dashboard, setDashboard] = useState(null);
    const [activePage, setActivePage] = useState("dashboard");
    const [configLoaded, setConfigLoaded] = useState(false);
    const [assessments, setAssessments] = useState([]);
    const [selectedReport, setSelectedReport] = useState(null);
    const [urlScans, setUrlScans] = useState([]);
    const [selectedUrlScan, setSelectedUrlScan] = useState(null);
    const [notice, setNotice] = useState("");
    const [theme, setTheme] = useState(() => localStorage.getItem("esa-theme") || "dark");
    const [sidebarCollapsed, setSidebarCollapsed] = useState(() => localStorage.getItem("esa-sidebar") === "collapsed");

    useEffect(() => {
      api
        .get("/api/config")
        .then((data) => {
          setConfig(data);
          setUser(data.user);
        })
        .catch(() => setNotice("Unable to load app configuration. Please refresh the page."))
        .finally(() => setConfigLoaded(true));
    }, []);

    useEffect(() => {
      if (user) {
        refreshData().catch(() => setNotice("Unable to refresh dashboard data."));
      }
    }, [user]);

    useEffect(() => {
      document.body.classList.remove("theme-dark", "theme-light");
      document.body.classList.add(`theme-${theme}`);
      localStorage.setItem("esa-theme", theme);
    }, [theme]);

    useEffect(() => {
      localStorage.setItem("esa-sidebar", sidebarCollapsed ? "collapsed" : "expanded");
    }, [sidebarCollapsed]);

    async function refreshData() {
      const [dashboardData, assessmentData, urlScanData] = await Promise.all([
        api.get("/api/dashboard"),
        api.get("/api/assessments"),
        api.get("/api/url-scans"),
      ]);
      setDashboard(dashboardData);
      setAssessments(assessmentData.assessments);
      setUrlScans(urlScanData.scans);
    }

    async function logout() {
      await api.post("/api/logout");
      setUser(null);
      setDashboard(null);
      setAssessments([]);
      setSelectedReport(null);
      setUrlScans([]);
      setSelectedUrlScan(null);
      setActivePage("dashboard");
    }

    async function saveAssessment(payload) {
      const data = await api.post("/api/assessments", payload);
      setNotice("Assessment saved. Risk report generated successfully.");
      setSelectedUrlScan(null);
      setSelectedReport({
        ...data.assessment,
        missing_controls: missingControls(data.assessment, config.questions),
      });
      await refreshData();
      setActivePage("report");
    }

    async function generateReport(id) {
      const data = await api.get(`/api/report/${id}`);
      setSelectedReport(data.report);
      setSelectedUrlScan(null);
      setActivePage("report");
    }

    async function runUrlScan(targetUrl) {
      const data = await api.post("/api/url-scans", { target_url: targetUrl });
      setSelectedUrlScan(data.scan);
      setSelectedReport(null);
      setNotice("URL security report generated and saved.");
      await refreshData();
      setActivePage("report");
    }

    function openUrlScanReport(scan) {
      setSelectedReport(null);
      setSelectedUrlScan(scan);
      setActivePage("report");
    }

    function clearSelectedReports() {
      setSelectedReport(null);
      setSelectedUrlScan(null);
    }

    if (!configLoaded) {
      return h(
        "div",
        { className: "app-loading" },
        h("div", { className: "spinner-border" }),
        h("p", null, "Loading workspace...")
      );
    }

    if (!user) {
      window.location.href = "/geo-auth/";
      return null;
    }

    return h(
      "div",
      { className: `app-shell theme-${theme} ${sidebarCollapsed ? "sidebar-collapsed" : "sidebar-expanded"}` },
      h(Topbar, {
        activePage,
        sidebarCollapsed,
        setActivePage,
        setSidebarCollapsed,
        theme,
        setTheme,
        user,
        onLogout: logout,
      }),
      h(
        "main",
        { className: "page-wrap page-enter" },
        notice &&
          h(
            "div",
            { className: "alert toast-alert d-flex align-items-center gap-2", role: "alert" },
            h("i", { className: "bi bi-check-circle-fill" }),
            h("span", null, notice)
          ),
        activePage === "dashboard" &&
          h(DashboardPage, {
            dashboard,
            assessments,
            questions: config.questions,
            onReport: generateReport,
            onNavigate: setActivePage,
          }),
        activePage === "assessment" &&
          h(AssessmentPage, { questions: config.questions, onSubmit: saveAssessment }),
        activePage === "recommendations" &&
          h(RecommendationsPage, { recommendations: config.recommendations }),
        activePage === "urlscan" &&
          h(UrlScanPage, {
            scans: urlScans,
            selectedScan: selectedUrlScan,
            onRunScan: runUrlScan,
            onSelectScan: openUrlScanReport,
          }),
        activePage === "report" &&
          h(ReportPage, {
            report: selectedReport,
            assessments,
            urlScans,
            selectedUrlScan,
            questions: config.questions,
            onReport: (id) => (id ? generateReport(id) : clearSelectedReports()),
            onUrlReport: openUrlScanReport,
            onNavigate: setActivePage,
          }),
        activePage === "architecture" && h(ArchitecturePage),
        activePage === "admin" && user.is_admin && h(AdminConsolePage, { currentUser: user, onUserUpdate: setUser })
      )
    );
  }

  function terminalLine(label, value, type) {
    return h(
      "div",
      { className: "terminal-line" },
      h("span", null, label),
      h("strong", { className: type }, value)
    );
  }

  function Topbar({ activePage, sidebarCollapsed, setActivePage, setSidebarCollapsed, theme, setTheme, user, onLogout }) {
    const nav = [
      ["dashboard", "Dashboard", "bi-speedometer2"],
      ["assessment", "Assess", "bi-clipboard-check"],
      ["urlscan", "URL Scan", "bi-link-45deg"],
      ["recommendations", "Actions", "bi-lightbulb"],
      ["report", "Reports", "bi-file-earmark-text"],
      ["architecture", "Architecture", "bi-diagram-3"],
    ];
    if (user.is_admin) {
      nav.push(["admin", "Admin", "bi-person-gear"]);
    }

    return h(
      "header",
      { className: "topbar" },
      h(
        "div",
        { className: "topbar-inner" },
        h(
          "div",
          { className: "sidebar-brand" },
          h("div", { className: "brand-mark top-brand" }, h("i", { className: "bi bi-shield-lock-fill" })),
          h(
            "div",
            { className: "brand-copy" },
            h("p", { className: "topbar-title" }, "Enterprise Security Assessment"),
            h("small", { className: "text-secondary" }, "Cybersecurity project workspace")
          ),
          h(
            "button",
            {
              className: "sidebar-toggle",
              onClick: () => setSidebarCollapsed((value) => !value),
              title: sidebarCollapsed ? "Show sidebar" : "Hide sidebar",
              type: "button",
            },
            h("i", { className: sidebarCollapsed ? "bi bi-layout-sidebar-inset" : "bi bi-layout-sidebar-inset-reverse" })
          )
        ),
        h(
          "div",
          { className: "sidebar-scroll-area" },
          h("div", { className: "sidebar-section-label" }, "Workspace"),
          h(
            "nav",
            { className: "nav nav-pills app-nav" },
            nav.map(([key, label, icon]) =>
              h(
                "button",
                {
                  className: `nav-link ${activePage === key ? "active" : ""}`,
                  key,
                  onClick: () => setActivePage(key),
                  type: "button",
                },
                h("i", { className: icon }),
                h("span", { className: "nav-text" }, label)
              )
            )
          )
        ),
        h(
          "div",
          { className: "sidebar-session" },
          h("div", { className: "sidebar-section-label session-label" }, "Session"),
          h(
            "div",
            { className: "user-cluster" },
            h(
              "div",
              { className: "account-card" },
              h("span", { className: "status-pill" }, h("i", { className: "bi bi-circle-fill" }), h("span", null, "Live")),
              h(
                "span",
                { className: "user-chip" },
                h("i", { className: "bi bi-person-circle" }),
                h("span", null, user.display_name)
              )
            ),
            h(
              "button",
              {
                className: "theme-toggle",
                onClick: () => setTheme(theme === "dark" ? "light" : "dark"),
                title: theme === "dark" ? "Switch to light theme" : "Switch to dark theme",
                type: "button",
              },
              h("i", { className: theme === "dark" ? "bi bi-sun" : "bi bi-moon-stars" }),
              h("span", null, theme === "dark" ? "Light" : "Dark")
            ),
            h(
              "button",
              { className: "icon-button logout-button", onClick: onLogout, title: "Logout", type: "button" },
              h("i", { className: "bi bi-box-arrow-right" }),
              h("span", null, "Logout")
            )
          )
        )
      )
    );
  }

  function DashboardPage({ dashboard, assessments, questions, onReport, onNavigate }) {
    const stats = dashboard?.stats || { total: 0, high: 0, medium: 0, low: 0, average_score: 0 };
    const latest = assessments[0];
    const total = Math.max(stats.total, 1);
    const coverage = latest ? controlCoverage(latest, questions) : 0;

    return h(
      "div",
      { className: "d-grid gap-4" },
      h(CommandHero, { stats, latest, coverage, onNavigate }),
      h(
        "div",
        { className: "row g-3 stagger-list" },
        h(MetricCard, { className: "total", icon: "bi-collection", label: "Total Assessments", value: stats.total, detail: "Stored in SQLite" }),
        h(MetricCard, { className: "high", icon: "bi-exclamation-octagon", label: "High Risks", value: stats.high, detail: `${Math.round((stats.high / total) * 100)}% of records` }),
        h(MetricCard, { className: "medium", icon: "bi-exclamation-triangle", label: "Medium Risks", value: stats.medium, detail: `${Math.round((stats.medium / total) * 100)}% of records` }),
        h(MetricCard, { className: "low", icon: "bi-check2-shield", label: "Low Risks", value: stats.low, detail: `${Math.round((stats.low / total) * 100)}% of records` })
      ),
      h(
        "div",
        { className: "row g-4" },
        h("div", { className: "col-xl-7" }, h(RiskDistribution, { stats })),
        h("div", { className: "col-xl-5" }, h(SecurityPulse, { assessments }))
      ),
      h(
        "div",
        { className: "row g-4" },
        h("div", { className: "col-xl-12" }, h(LiveThreatFeed))
      ),
      h(
        "div",
        { className: "row g-4" },
        h("div", { className: "col-xl-5" }, h(SecurityHealthWidget, { score: latest ? healthScore(latest.risk_score) : 82, riskLevel: latest?.risk_level || "Low" })),
        h("div", { className: "col-xl-7" }, h(ThreatHeatMap))
      ),
      h(
        "section",
        { className: "panel data-panel" },
        h(
          "div",
          { className: "panel-head" },
          h("div", null, h("h2", { className: "section-title" }, "Assessment Register"), h("p", { className: "section-subtitle" }, "Latest saved risk assessments and report actions")),
          h(
            "div",
            { className: "register-actions" },
            h("span", { className: "presentation-chip" }, h("i", { className: "bi bi-display" }), "Presentation Ready"),
            h(
              "button",
              { className: "btn btn-outline-primary", onClick: () => onNavigate("assessment"), type: "button" },
              h("i", { className: "bi bi-plus-lg me-2" }),
              "New Assessment"
            )
          )
        ),
        h(AssessmentTable, { assessments, onReport })
      )
    );
  }

  function CommandHero({ stats, latest, coverage, onNavigate }) {
    const level = latest?.risk_level || "Low";
    const copy = riskCopy[level];

    return h(
      "section",
      { className: "command-hero panel" },
      h(
        "div",
        { className: "hero-copy" },
        h("span", { className: "eyebrow" }, "Command Center"),
        h("h1", null, "Enterprise Risk Posture"),
        h(
          "p",
          null,
          latest
            ? `${latest.organization_name} is currently classified as ${latest.risk_level} risk with a score of ${latest.risk_score}.`
            : "Start an assessment to calculate security risk and generate a report."
        ),
        h(
          "div",
          { className: "hero-actions" },
          h(
            "button",
            { className: "btn btn-primary", onClick: () => onNavigate("assessment"), type: "button" },
            h("i", { className: "bi bi-radar me-2" }),
            "Run Assessment"
          ),
          h(
            "button",
            { className: "btn btn-light", onClick: () => onNavigate("architecture"), type: "button" },
            h("i", { className: "bi bi-diagram-3 me-2" }),
            "View Architecture"
          )
        )
      ),
      h(
        "div",
        { className: "hero-status-card" },
        h("div", { className: `status-icon ${level.toLowerCase()}` }, h("i", { className: copy.icon })),
        h("span", { className: "eyebrow" }, copy.tone),
        h("h2", null, `${stats.average_score || 0}`),
        h("p", null, copy.summary),
        h(
          "div",
          { className: "control-meter" },
          h("span", null, "Latest control coverage"),
          h("strong", null, `${coverage}%`),
          h("div", { className: "meter-track" }, h("div", { className: "meter-fill", style: { width: `${coverage}%` } }))
        )
      )
    );
  }

  function MetricCard({ className, icon, label, value, detail }) {
    return h(
      "div",
      { className: "col-6 col-lg-3" },
      h(
        "div",
        { className: `panel metric ${className}` },
        h("div", { className: "metric-icon" }, h("i", { className: icon })),
        h("div", { className: "metric-label" }, label),
        h("div", { className: "metric-value count-pop" }, value),
        h("div", { className: "metric-detail" }, detail)
      )
    );
  }

  function RiskDistribution({ stats }) {
    const total = Math.max(stats.total || 0, 1);
    const rows = [
      ["High", stats.high || 0, "high"],
      ["Medium", stats.medium || 0, "medium"],
      ["Low", stats.low || 0, "low"],
    ];

    return h(
      "section",
      { className: "panel panel-pad distribution-panel" },
      h("div", { className: "panel-mini-head" }, h("h2", { className: "section-title" }, "Risk Distribution"), h("i", { className: "bi bi-bar-chart" })),
      h(
        "div",
        { className: "distribution-list" },
        rows.map(([label, value, tone]) => {
          const percent = Math.round((value / total) * 100);
          return h(
            "div",
            { className: "distribution-row", key: label },
            h("div", { className: "d-flex justify-content-between" }, h("span", null, label), h("strong", null, `${value} (${percent}%)`)),
            h("div", { className: "distribution-track" }, h("div", { className: `distribution-fill ${tone}`, style: { width: `${percent}%` } }))
          );
        })
      )
    );
  }

  function SecurityPulse({ assessments }) {
    const visible = assessments.slice(0, 4);

    return h(
      "section",
      { className: "panel panel-pad pulse-panel" },
      h("div", { className: "panel-mini-head" }, h("h2", { className: "section-title" }, "Security Pulse"), h("i", { className: "bi bi-activity" })),
      visible.length
        ? h(
            "div",
            { className: "timeline" },
            visible.map((assessment) =>
              h(
                "div",
                { className: "timeline-item", key: assessment.id },
                h("span", { className: `timeline-dot ${assessment.risk_level.toLowerCase()}` }),
                h("div", null, h("strong", null, assessment.organization_name), h("p", null, `${assessment.risk_level} risk score ${assessment.risk_score}`))
              )
            )
          )
        : h("div", { className: "empty-state compact" }, "No activity yet.")
    );
  }

  function LiveThreatFeed() {
    return h(
      "section",
      { className: "panel panel-pad threat-feed" },
      h("div", { className: "panel-mini-head" }, h("h2", { className: "section-title" }, "Live Cyber Threat Feed"), h("span", { className: "live-dot" }, "LIVE")),
      h(
        "div",
        { className: "threat-list" },
        threatFeed.map((threat, index) =>
          h(
            "div",
            { className: `threat-card ${threat.severity.toLowerCase()}`, key: threat.title, style: { animationDelay: `${index * 80}ms` } },
            h("i", { className: threat.icon }),
            h("div", null, h("strong", null, threat.title), h("p", null, threat.detail)),
            h("span", null, threat.severity)
          )
        )
      )
    );
  }

  function SecurityHealthWidget({ score, riskLevel, embedded }) {
    return h(
      embedded ? "div" : "section",
      { className: `${embedded ? "embedded-widget" : "panel panel-pad"} health-panel` },
      h("div", { className: "panel-mini-head" }, h("h2", { className: "section-title" }, "Security Health Score"), h("i", { className: "bi bi-battery-charging" })),
      h("div", { className: `battery-shell ${healthTone(score)}` }, h("div", { className: "battery-fill", style: { width: `${score}%` } })),
      h("div", { className: "health-score" }, h("strong", null, `${score} / 100`), h("span", null, `${riskLevel} risk posture`)),
      h(MaturityBadge, { score })
    );
  }

  function ThreatHeatMap() {
    return h(
      "section",
      { className: "panel panel-pad heatmap-panel" },
      h("div", { className: "panel-mini-head" }, h("h2", { className: "section-title" }, "Threat Heat Map"), h("i", { className: "bi bi-grid-3x3-gap" })),
      h(
        "div",
        { className: "heatmap-grid" },
        heatMapAreas.map((item) =>
          h(
            "div",
            { className: `heat-cell ${item.risk.toLowerCase()}`, key: item.area },
            h("span", null, item.area),
            h("strong", null, item.risk),
            h("small", null, item.reason)
          )
        )
      )
    );
  }

  function AssessmentPage({ questions, onSubmit }) {
    const initialAnswers = useMemo(
      () => Object.fromEntries(questions.map((question) => [question.id, "yes"])),
      [questions]
    );
    const [form, setForm] = useState({
      organization_name: "College Network",
      assessor_name: "Student Assessor",
      answers: initialAnswers,
    });
    const [error, setError] = useState("");
    const [loading, setLoading] = useState(false);
    const risk = calculateRisk(questions, form.answers);
    const answeredYes = questions.filter((question) => form.answers[question.id] === "yes").length;
    const coverage = questions.length ? Math.round((answeredYes / questions.length) * 100) : 0;

    useEffect(() => {
      setForm((current) => ({ ...current, answers: initialAnswers }));
    }, [initialAnswers]);

    function updateAnswer(questionId, value) {
      setForm((current) => ({
        ...current,
        answers: { ...current.answers, [questionId]: value },
      }));
    }

    async function submit(event) {
      event.preventDefault();
      setLoading(true);
      setError("");
      try {
        await onSubmit(form);
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    }

    return h(
      "div",
      { className: "d-grid gap-4" },
      h(PageHeader, {
        title: "Security Assessment Form",
        subtitle: "Interactive control checklist with live risk scoring",
      }),
      h(
        "form",
        { onSubmit: submit },
        h(
          "div",
          { className: "row g-4" },
          h(
            "div",
            { className: "col-lg-8" },
            h(
              "section",
              { className: "panel panel-pad assessment-panel" },
              error && h("div", { className: "alert alert-danger", role: "alert" }, error),
              h(
                "div",
                { className: "row g-3 mb-4" },
                h(FieldInput, {
                  id: "organization",
                  label: "Organization / Department",
                  value: form.organization_name,
                  onChange: (value) => setForm({ ...form, organization_name: value }),
                }),
                h(FieldInput, {
                  id: "assessor",
                  label: "Assessor Name",
                  value: form.assessor_name,
                  onChange: (value) => setForm({ ...form, assessor_name: value }),
                })
              ),
              h(
                "div",
                { className: "assessment-progress" },
                h("span", null, "Control coverage"),
                h("strong", null, `${coverage}%`),
                h("div", { className: "meter-track" }, h("div", { className: "meter-fill", style: { width: `${coverage}%` } }))
              ),
              h(
                "div",
                { className: "assessment-grid advanced-grid" },
                questions.map((question, index) =>
                  h(QuestionTile, {
                    answer: form.answers[question.id] || "yes",
                    index,
                    key: question.id,
                    onChange: (value) => updateAnswer(question.id, value),
                    question,
                  })
                )
              )
            )
          ),
          h("div", { className: "col-lg-4" }, h(RiskPreview, { coverage, risk, loading }))
        )
      )
    );
  }

  function FieldInput({ id, label, value, onChange }) {
    return h(
      "div",
      { className: "col-md-6" },
      h("label", { className: "form-label", htmlFor: id }, label),
      h("input", {
        className: "form-control pro-input",
        id,
        onChange: (event) => onChange(event.target.value),
        required: true,
        type: "text",
        value,
      })
    );
  }

  function QuestionTile({ answer, index, onChange, question }) {
    const isYes = answer === "yes";

    return h(
      "div",
      { className: `question-card advanced-question ${isYes ? "enabled" : "missing"}`, style: { animationDelay: `${index * 45}ms` } },
      h(
        "div",
        { className: "question-top" },
        h("div", { className: "question-icon" }, h("i", { className: questionIcons[question.id] || "bi-shield" })),
        h("span", { className: "weight-chip" }, `${question.weight} pts`)
      ),
      h("label", { className: "form-label" }, question.label),
      h("small", { className: "text-secondary d-block" }, question.control),
      h(
        "div",
        { className: "segmented-control", role: "group", "aria-label": question.label },
        h(
          "button",
          {
            className: isYes ? "active" : "",
            onClick: () => onChange("yes"),
            type: "button",
          },
          h("i", { className: "bi bi-check2" }),
          "Yes"
        ),
        h(
          "button",
          {
            className: !isYes ? "active danger" : "",
            onClick: () => onChange("no"),
            type: "button",
          },
          h("i", { className: "bi bi-x-lg" }),
          "No"
        )
      )
    );
  }

  function RiskPreview({ coverage, risk, loading }) {
    const copy = riskCopy[risk.level];

    return h(
      "aside",
      { className: "panel panel-pad risk-preview advanced-risk" },
      h("div", { className: "panel-mini-head" }, h("h2", { className: "section-title" }, "Live Risk Engine"), h("i", { className: "bi bi-cpu" })),
      h(RiskSpeedometer, { risk }),
      h("div", { className: `badge-risk ${risk.level.toLowerCase()} d-inline-flex align-items-center gap-2 my-3` }, h("i", { className: copy.icon }), `${risk.level} Risk`),
      h("p", { className: "text-secondary" }, copy.summary),
      h(SecurityHealthWidget, { score: healthScore(risk.score), riskLevel: risk.level, embedded: true }),
      h(
        "div",
        { className: "risk-stats" },
        h("div", null, h("span", null, "Risk Score"), h("strong", null, risk.score)),
        h("div", null, h("span", null, "Coverage"), h("strong", null, `${coverage}%`))
      ),
      h(
        "button",
        { className: "btn btn-primary w-100", disabled: loading, type: "submit" },
        h("i", { className: "bi bi-save me-2" }),
        loading ? "Saving..." : "Save and Generate Report"
      )
    );
  }

  function RiskSpeedometer({ risk }) {
    const angle = -78 + (Math.min(risk.score, 100) / 100) * 156;

    return h(
      "div",
      { className: `speedometer ${risk.level.toLowerCase()}` },
      h(
        "div",
        { className: "speedometer-arc" },
        h("div", { className: "speed-needle", style: { transform: `rotate(${angle}deg)` } }),
        h("div", { className: "speed-hub" })
      ),
      h("div", { className: "speed-labels" }, h("span", null, "LOW"), h("span", null, "MEDIUM"), h("span", null, "HIGH")),
      h("div", { className: "speed-score" }, h("strong", null, risk.score), h("span", null, "Risk Score"))
    );
  }

  function RiskGauge({ risk }) {
    const circumference = 2 * Math.PI * 54;
    const offset = circumference - (Math.min(risk.score, 100) / 100) * circumference;

    return h(
      "div",
      { className: `risk-gauge ${risk.level.toLowerCase()}` },
      h(
        "svg",
        { viewBox: "0 0 140 140", role: "img", "aria-label": `${risk.level} risk score ${risk.score}` },
        h("circle", { className: "gauge-bg", cx: "70", cy: "70", r: "54" }),
        h("circle", {
          className: "gauge-value",
          cx: "70",
          cy: "70",
          r: "54",
          style: { strokeDasharray: circumference, strokeDashoffset: offset },
        })
      ),
      h("div", { className: "gauge-center" }, h("strong", null, risk.score), h("span", null, "score"))
    );
  }

  function RecommendationsPage({ recommendations }) {
    const [level, setLevel] = useState("High");
    const levels = ["High", "Medium", "Low"];

    return h(
      "div",
      { className: "d-grid gap-4" },
      h(PageHeader, {
        title: "Recommendations",
        subtitle: "Prioritized actions mapped to the selected risk level",
      }),
      h(
        "section",
        { className: "recommendation-board" },
        h(
          "div",
          { className: "risk-tabs" },
          levels.map((item) =>
            h(
              "button",
              {
                className: `${level === item ? "active" : ""} ${item.toLowerCase()}`,
                key: item,
                onClick: () => setLevel(item),
                type: "button",
              },
              h("i", { className: riskCopy[item].icon }),
              h("span", null, item),
              h("small", null, riskCopy[item].tone)
            )
          )
        ),
        h(
          "div",
          { className: `panel panel-pad recommendation-detail ${level.toLowerCase()}` },
          h("div", { className: "panel-mini-head" }, h("h2", { className: "section-title" }, `${level} Risk Action Plan`), h("i", { className: "bi bi-list-check" })),
          h(
            "ul",
            { className: "recommendation-list advanced-list" },
            (recommendations[level] || []).map((recommendation, index) =>
              h(
                "li",
                { key: recommendation, style: { animationDelay: `${index * 60}ms` } },
                h("span", { className: "step-index" }, String(index + 1).padStart(2, "0")),
                h("span", null, recommendation)
              )
            )
          )
        )
      )
    );
  }

  function UrlScanPage({ scans, selectedScan, onRunScan, onSelectScan }) {
    const [targetUrl, setTargetUrl] = useState("");
    const [error, setError] = useState("");
    const [loading, setLoading] = useState(false);

    async function submit(event) {
      event.preventDefault();
      setLoading(true);
      setError("");
      try {
        await onRunScan(targetUrl);
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    }

    return h(
      "div",
      { className: "d-grid gap-4" },
      h(PageHeader, {
        title: "URL Security Scanner",
        subtitle: "Phishing link review, brute-force exposure signals, vulnerability checks, and saved URL reports",
      }),
      h(
        "div",
        { className: "row g-4" },
        h(
          "div",
          { className: "col-xl-5" },
          h(
            "section",
            { className: "panel panel-pad url-scan-panel" },
            h("div", { className: "panel-mini-head mb-3" }, h("h2", { className: "section-title" }, "Scan Target"), h("i", { className: "bi bi-link-45deg" })),
            error && h("div", { className: "alert alert-danger", role: "alert" }, error),
            h(
              "form",
              { onSubmit: submit },
              h(
                "label",
                { className: "form-label fw-bold", htmlFor: "target-url" },
                "URL or domain"
              ),
              h(
                "div",
                { className: "url-input-row" },
                h("input", {
                  className: "form-control pro-input",
                  id: "target-url",
                  onChange: (event) => setTargetUrl(event.target.value),
                  placeholder: "https://example.com/login",
                  required: true,
                  type: "text",
                  value: targetUrl,
                }),
                h(
                  "button",
                  { className: "btn btn-primary", disabled: loading, type: "submit" },
                  loading
                    ? h(React.Fragment, null, h("span", { className: "spinner-border spinner-border-sm me-2" }), "Checking")
                    : h(React.Fragment, null, h("i", { className: "bi bi-search me-2" }), "Run Checks")
                )
              )
            ),
            h(
              "div",
              { className: "url-check-grid" },
              h(UrlCheckCard, { icon: "bi-envelope-exclamation", title: "Phishing Link", detail: "Domain, URL wording, forms, redirects, and page language" }),
              h(UrlCheckCard, { icon: "bi-key", title: "Brute Force Exposure", detail: "Login form, CSRF, bot challenge, HTTPS, and rate-limit hints" }),
              h(UrlCheckCard, { icon: "bi-bug", title: "Vulnerability Test", detail: "Security headers, cookies, CORS, mixed content, and debug leakage" })
            ),
            h(
              "div",
              { className: "scan-safety-note" },
              h("i", { className: "bi bi-shield-lock" }),
              h("span", null, "The scanner performs passive checks only and does not try passwords or exploit the target.")
            )
          )
        ),
        h(
          "div",
          { className: "col-xl-7" },
          selectedScan
            ? h(UrlScanSnapshot, { scan: selectedScan })
            : h(
                "section",
                { className: "panel panel-pad url-empty-panel" },
                h("i", { className: "bi bi-radar" }),
                h("h2", null, "Ready for a URL report"),
                h("p", null, "Enter an authorized URL to generate phishing, brute-force exposure, and vulnerability findings.")
              )
        )
      ),
      h(
        "section",
        { className: "panel data-panel" },
        h(
          "div",
          { className: "panel-head" },
          h("div", null, h("h2", { className: "section-title" }, "Saved URL Reports"), h("p", { className: "section-subtitle" }, "Previously generated URL security reports")),
          selectedScan &&
            h("span", { className: `badge-risk ${selectedScan.risk_level.toLowerCase()}` }, `${selectedScan.risk_level} Risk`)
        ),
        h(UrlScanTable, { scans, onSelectScan })
      ),
      selectedScan && h(UrlScanReport, { scan: selectedScan })
    );
  }

  function UrlCheckCard({ detail, icon, title }) {
    return h(
      "div",
      { className: "url-check-card" },
      h("i", { className: `bi ${icon}` }),
      h("strong", null, title),
      h("span", null, detail)
    );
  }

  function UrlScanSnapshot({ scan }) {
    const counts = findingCounts(scan.findings);
    return h(
      "section",
      { className: "panel panel-pad url-snapshot" },
      h(
        "div",
        { className: "url-snapshot-head" },
        h(
          "div",
          null,
          h("span", { className: "eyebrow" }, "Generated URL Report"),
          h("h2", null, scanTargetLabel(scan)),
          h("p", null, scan.page_title || scan.final_url || scan.normalized_url)
        ),
        h(
          "div",
          { className: "url-score-orb" },
          h("strong", null, scan.overall_score),
          h("span", null, "risk score")
        )
      ),
      h(
        "div",
        { className: "url-score-grid" },
        h(UrlScoreTile, { label: "Phishing", value: scan.scores.phishing, icon: "bi-envelope-exclamation" }),
        h(UrlScoreTile, { label: "Brute Force", value: scan.scores.brute_force, icon: "bi-key" }),
        h(UrlScoreTile, { label: "Vulnerability", value: scan.scores.vulnerability, icon: "bi-bug" })
      ),
      h(
        "div",
        { className: "url-finding-counts" },
        h("span", null, h("i", { className: "bi bi-x-octagon" }), `${counts.fail} failed`),
        h("span", null, h("i", { className: "bi bi-exclamation-triangle" }), `${counts.warn} warnings`),
        h("span", null, h("i", { className: "bi bi-check-circle" }), `${counts.pass} passed`)
      )
    );
  }

  function UrlScoreTile({ icon, label, value }) {
    const tone = value >= 70 ? "high" : value >= 35 ? "medium" : "low";
    return h(
      "div",
      { className: `url-score-tile ${tone}` },
      h("i", { className: `bi ${icon}` }),
      h("span", null, label),
      h("strong", null, value)
    );
  }

  function UrlScanTable({ scans, onSelectScan }) {
    if (!scans.length) {
      return h("div", { className: "empty-state" }, "No URL scan reports saved yet.");
    }

    return h(
      "div",
      { className: "table-responsive register-table-wrap" },
      h(
        "table",
        { className: "table table-hover align-middle pro-table url-report-table" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "Target"),
            h("th", null, "Risk"),
            h("th", null, "Phishing"),
            h("th", null, "Brute Force"),
            h("th", null, "Vulnerability"),
            h("th", null, "Date"),
            h("th", { className: "text-end" }, "Report")
          )
        ),
        h(
          "tbody",
          null,
          scans.map((scan) =>
            h(
              "tr",
              { key: scan.id },
              h("td", null, h("div", { className: "table-title" }, h("i", { className: "bi bi-link-45deg" }), h("span", null, scanTargetLabel(scan)))),
              h("td", null, h("span", { className: `badge-risk ${scan.risk_level.toLowerCase()}` }, scan.risk_level)),
              h("td", null, h("strong", null, scan.scores.phishing)),
              h("td", null, h("strong", null, scan.scores.brute_force)),
              h("td", null, h("strong", null, scan.scores.vulnerability)),
              h("td", null, formatDate(scan.created_at)),
              h(
                "td",
                { className: "text-end" },
                h(
                  "button",
                  { className: "btn btn-sm btn-outline-primary", onClick: () => onSelectScan(scan), type: "button" },
                  h("i", { className: "bi bi-file-earmark-text me-1" }),
                  "Open"
                )
              )
            )
          )
        )
      )
    );
  }

  function UrlScanReport({ scan }) {
    const [copied, setCopied] = useState(false);
    const categories = ["Phishing", "Brute Force", "Vulnerability"];

    async function copySummary() {
      const summary = buildUrlScanSummaryText(scan);
      try {
        await navigator.clipboard.writeText(summary);
      } catch (_err) {
        const textArea = document.createElement("textarea");
        textArea.value = summary;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand("copy");
        document.body.removeChild(textArea);
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    }

    return h(
      "section",
      { className: "panel panel-pad url-report-box" },
      h(
        "div",
        { className: "url-report-top" },
        h(
          "div",
          null,
          h("span", { className: "eyebrow" }, "All Checks Report"),
          h("h2", null, scanTargetLabel(scan)),
          h("p", null, `Generated ${formatDate(scan.created_at)} | HTTP ${scan.status_code || "N/A"}`)
        ),
        h(
          "div",
          { className: "report-actions" },
          h(
            "button",
            { className: "btn btn-primary", onClick: () => downloadUrlScanPdf(scan), type: "button" },
            h("i", { className: "bi bi-filetype-pdf me-2" }),
            "PDF"
          ),
          h(
            "button",
            { className: "btn btn-outline-primary", onClick: () => exportUrlScanJson(scan), type: "button" },
            h("i", { className: "bi bi-braces me-2" }),
            "JSON"
          ),
          h(
            "button",
            { className: "btn btn-outline-primary", onClick: copySummary, type: "button" },
            h("i", { className: copied ? "bi bi-check2 me-2" : "bi bi-clipboard me-2" }),
            copied ? "Copied" : "Copy"
          ),
          h(
            "button",
            { className: "btn btn-outline-primary", onClick: () => window.print(), type: "button" },
            h("i", { className: "bi bi-printer me-2" }),
            "Print"
          )
        )
      ),
      h(
        "div",
        { className: "scan-methodology" },
        h("i", { className: "bi bi-info-circle" }),
        h("span", null, scan.methodology || "Passive URL, header, cookie, form, and content checks only.")
      ),
      categories.map((category) =>
        h(
          "div",
          { className: "url-finding-section", key: category },
          h("div", { className: "url-finding-head" }, h("h3", null, category), h("span", null, `${scan.scores[scoreKey(category)]} score`)),
          h(
            "div",
            { className: "url-finding-list" },
            scan.findings
              .filter((finding) => finding.category === category)
              .map((finding, index) => h(UrlFindingRow, { finding, key: `${category}-${index}` }))
          )
        )
      )
    );
  }

  function UrlFindingRow({ finding }) {
    const icon =
      finding.status === "pass"
        ? "bi-check-circle"
        : finding.status === "fail"
          ? "bi-x-octagon"
          : finding.status === "info"
            ? "bi-info-circle"
            : "bi-exclamation-triangle";

    return h(
      "div",
      { className: `url-finding-row ${finding.status} ${finding.severity.toLowerCase()}` },
      h("i", { className: `bi ${icon}` }),
      h(
        "div",
        null,
        h("div", { className: "url-finding-title" }, h("strong", null, finding.title), h("span", null, finding.severity)),
        h("p", null, finding.detail),
        h("small", null, finding.recommendation)
      )
    );
  }

  function ReportPage({ report, assessments, urlScans, selectedUrlScan, questions, onReport, onUrlReport, onNavigate }) {
    const [copied, setCopied] = useState(false);
    const hasSelectedReport = report || selectedUrlScan;

    async function copySummary() {
      const summary = buildReportSummaryText(report, questions);
      try {
        await navigator.clipboard.writeText(summary);
      } catch (_err) {
        const textArea = document.createElement("textarea");
        textArea.value = summary;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand("copy");
        document.body.removeChild(textArea);
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    }

    return h(
      "div",
      { className: "d-grid gap-4" },
      h(PageHeader, {
        title: "Report Generation",
        subtitle: "Saved assessment and URL security reports with export actions",
        action:
          hasSelectedReport &&
          h("div", { className: "report-actions" },
            h(
              "button",
              { className: "btn btn-outline-primary", onClick: () => onReport(null), type: "button" },
              h("i", { className: "bi bi-list-ul me-2" }),
              "Select Report"
            ),
            report &&
              h(
                "button",
                { className: "btn btn-primary", onClick: () => downloadPdfReport(report, questions), type: "button" },
                h("i", { className: "bi bi-filetype-pdf me-2" }),
                "Generate PDF Report"
              ),
            report &&
              h(
                "button",
                { className: "btn btn-outline-primary", onClick: () => exportJsonReport(report, questions), type: "button" },
                h("i", { className: "bi bi-braces me-2" }),
                "Export JSON"
              ),
            report &&
              h(
                "button",
                { className: "btn btn-outline-primary", onClick: copySummary, type: "button" },
                h("i", { className: copied ? "bi bi-check2 me-2" : "bi bi-clipboard me-2" }),
                copied ? "Copied" : "Copy Summary"
              ),
            report &&
              h(
                "button",
                { className: "btn btn-outline-primary", onClick: () => window.print(), type: "button" },
                h("i", { className: "bi bi-printer me-2" }),
                "Print"
              )
          ),
      }),
      !hasSelectedReport &&
        h(ReportLibrary, { assessments, urlScans, onReport, onUrlReport, onNavigate }),
      report && h(ReportSummary, { report, questions }),
      selectedUrlScan && h(UrlScanReport, { scan: selectedUrlScan })
    );
  }

  function ReportLibrary({ assessments, urlScans, onReport, onUrlReport, onNavigate }) {
    return h(
      React.Fragment,
      null,
      h(
        "section",
        { className: "panel panel-pad data-panel report-select-panel" },
        h("div", { className: "panel-mini-head mb-3" }, h("h2", { className: "section-title" }, "Saved Assessment Reports"), h("i", { className: "bi bi-file-earmark-text" })),
        assessments.length
          ? h(AssessmentTable, { assessments, onReport })
          : h(
              "div",
              { className: "empty-state" },
              h(
                "div",
                null,
                h("p", { className: "mb-3" }, "No assessments are available."),
                h(
                  "button",
                  { className: "btn btn-primary", onClick: () => onNavigate("assessment"), type: "button" },
                  h("i", { className: "bi bi-plus-lg me-2" }),
                  "New Assessment"
                )
              )
            )
      ),
      h(
        "section",
        { className: "panel panel-pad data-panel report-select-panel" },
        h("div", { className: "panel-mini-head mb-3" }, h("h2", { className: "section-title" }, "Saved URL Security Reports"), h("i", { className: "bi bi-link-45deg" })),
        urlScans.length
          ? h(UrlScanTable, { scans: urlScans, onSelectScan: onUrlReport })
          : h(
              "div",
              { className: "empty-state" },
              h(
                "div",
                null,
                h("p", { className: "mb-3" }, "No URL scan reports are available."),
                h(
                  "button",
                  { className: "btn btn-primary", onClick: () => onNavigate("urlscan"), type: "button" },
                  h("i", { className: "bi bi-search me-2" }),
                  "New URL Scan"
                )
              )
            )
      )
    );
  }

  function ReportSummary({ report, questions }) {
    const missing = report.missing_controls || missingControls(report, questions);
    const coverage = controlCoverage(report, questions);
    const passed = questions.length - missing.length;
    const priorityPlan = buildPriorityPlan(report, questions);

    return h(
      "section",
      { className: "panel panel-pad report-box advanced-report" },
      h(
        "div",
        { className: "report-header" },
        h(
          "div",
          null,
          h("span", { className: "eyebrow" }, "Generated Security Report"),
          h("h2", null, report.organization_name),
          h("p", null, `Assessed by ${report.assessor_name} on ${formatDate(report.created_at)}`)
        ),
        h(
          "div",
          { className: "report-risk" },
          h("div", { className: `badge-risk ${report.risk_level.toLowerCase()}` }, `${report.risk_level} Risk`),
          h("strong", null, report.risk_score),
          h("span", null, "risk score")
        )
      ),
      h(
        "div",
        { className: "report-stat-grid" },
        h(ReportStat, { label: "Controls Passed", value: passed, icon: "bi-check2-circle" }),
        h(ReportStat, { label: "Missing Controls", value: missing.length, icon: "bi-exclamation-triangle" }),
        h(ReportStat, { label: "Coverage", value: `${coverage}%`, icon: "bi-pie-chart" }),
        h(ReportStat, { label: "Maturity Level", value: maturityLevel(healthScore(report.risk_score)).label, icon: "bi-layers" })
      ),
      h(
        "div",
        { className: "report-executive-summary" },
        h("div", null, h("span", { className: "eyebrow" }, "Executive Summary"), h("h3", null, reportExecutiveSummary(report, coverage, missing.length))),
        h(
          "div",
          { className: "priority-plan" },
          priorityPlan.map((item, index) =>
            h("div", { className: "priority-step", key: item }, h("span", null, String(index + 1).padStart(2, "0")), h("strong", null, item))
          )
        )
      ),
      h("div", { className: "row g-4 mb-4" },
        h("div", { className: "col-lg-12" }, h(SecurityHealthWidget, { score: healthScore(report.risk_score), riskLevel: report.risk_level, embedded: true }))
      ),
      h(
        "div",
        { className: "row g-4" },
        h(
          "div",
          { className: "col-lg-6" },
          h("h3", { className: "h5 fw-bold mb-3" }, "Control Evidence"),
          h(
            "div",
            { className: "control-evidence" },
            questions.map((question) =>
              h(
                "div",
                { className: `evidence-row ${report.answers[question.id] === "yes" ? "pass" : "fail"}`, key: question.id },
                h("i", { className: questionIcons[question.id] || "bi-shield" }),
                h("span", null, question.label),
                h("strong", null, report.answers[question.id] === "yes" ? "Yes" : "No")
              )
            )
          )
        ),
        h(
          "div",
          { className: "col-lg-6" },
          h("h3", { className: "h5 fw-bold mb-3" }, "Missing Controls"),
          missing.length
            ? h(
                "ul",
                { className: "recommendation-list advanced-list mb-4" },
                missing.map((item, index) =>
                  h("li", { key: item.id }, h("span", { className: "step-index" }, String(index + 1).padStart(2, "0")), h("span", null, item.control))
                )
              )
            : h("p", { className: "text-secondary" }, "All listed controls are currently marked as available."),
          h("h3", { className: "h5 fw-bold mb-3" }, "Recommended Action"),
          h(
            "ul",
            { className: "recommendation-list advanced-list" },
            (report.recommendations || []).map((item, index) =>
              h("li", { key: item }, h("span", { className: "step-index" }, String(index + 1).padStart(2, "0")), h("span", null, item))
            )
          )
        )
      )
    );
  }

  function ReportStat({ icon, label, value }) {
    return h(
      "div",
      { className: "report-stat" },
      h("i", { className: icon }),
      h("span", null, label),
      h("strong", null, value)
    );
  }

  function ArchitecturePage() {
    const components = [
      { key: "internet", x: 55, y: 50, width: 150, height: 78, title: "Internet", subtitle: "Untrusted zone", variant: "warn", icon: "bi-globe", status: "High exposure. Filter all inbound traffic through firewall rules." },
      { key: "firewall", x: 320, y: 50, width: 160, height: 78, title: "Next-Gen Firewall", subtitle: "IPS, NAT, ACL", variant: "secure", icon: "bi-bricks", status: "Protected. Enable IPS, block unused ports, and review policies weekly." },
      { key: "dmz", x: 600, y: 50, width: 165, height: 78, title: "DMZ", subtitle: "Web, VPN, proxy", variant: "warn", icon: "bi-hdd-network", status: "Medium risk. Keep public services patched and isolated." },
      { key: "siem", x: 590, y: 220, width: 170, height: 84, title: "SIEM + SOC", subtitle: "Logs and alerts", variant: "secure", icon: "bi-activity", status: "Healthy. Centralize logs and tune alerts for brute force and malware." },
      { key: "switch", x: 310, y: 235, width: 180, height: 84, title: "Core Switch", subtitle: "VLAN routing", variant: "secure", icon: "bi-diagram-3", status: "Protected. Maintain VLAN segmentation and admin-only management." },
      { key: "user", x: 55, y: 220, width: 180, height: 84, title: "User VLAN", subtitle: "Labs and offices", variant: "", icon: "bi-pc-display", status: "Medium risk. Enforce endpoint security and restrict lateral traffic." },
      { key: "backup", x: 300, y: 350, width: 200, height: 58, title: "Backup Server", subtitle: "Offline recovery", variant: "secure", icon: "bi-database-check", status: "Protected. Test restore jobs and keep offline copies." },
      { key: "iam", x: 35, y: 350, width: 210, height: 58, title: "MFA + IAM", subtitle: "Identity control", variant: "secure", icon: "bi-fingerprint", status: "Critical control. MFA should be mandatory for admins and remote users." },
      { key: "admin", x: 555, y: 350, width: 220, height: 58, title: "Admin Network", subtitle: "Privileged access", variant: "secure", icon: "bi-person-lock", status: "Protected. Restrict admin access and log every privileged session." },
    ];
    const [selected, setSelected] = useState(components[1]);

    return h(
      "div",
      { className: "d-grid gap-4" },
      h(PageHeader, {
        title: "Security Architecture",
        subtitle: "Animated reference architecture for a secure college enterprise network",
      }),
      h(
        "div",
        { className: "row g-4" },
        h(
          "div",
          { className: "col-lg-8" },
          h(
            "section",
            { className: "architecture-diagram advanced-architecture" },
            h(
              "svg",
              { viewBox: "0 0 820 430", role: "img", "aria-label": "Network security architecture diagram" },
              h("defs", null, h("marker", { id: "arrow", markerHeight: "8", markerWidth: "8", orient: "auto", refX: "7", refY: "4" }, h("path", { d: "M0,0 L8,4 L0,8 Z", fill: "#5d746d" }))),
              archLine(150, 90, 320, 90),
              archLine(480, 90, 650, 90),
              archLine(650, 130, 650, 220),
              archLine(480, 285, 610, 260),
              archLine(320, 285, 180, 260),
              archLine(400, 130, 400, 235),
              archLine(400, 315, 400, 360),
              components.map((item) => archNode(item, selected.key === item.key, setSelected))
            )
          )
        ),
        h(
          "div",
          { className: "col-lg-4" },
          h(
            "section",
            { className: "panel panel-pad h-100 architecture-copy" },
            h("div", { className: "panel-mini-head mb-3" }, h("h2", { className: "section-title" }, "Architecture Controls"), h("i", { className: "bi bi-shield-lock" })),
            h(
              "div",
              { className: "component-status" },
              h("span", null, "Selected Component"),
              h("strong", null, selected.title),
              h("p", null, selected.status)
            ),
            h(
              "ul",
              { className: "recommendation-list advanced-list" },
              [
                "Firewall filters inbound and outbound traffic using access rules.",
                "DMZ isolates public systems from internal college resources.",
                "Segmentation separates student labs, offices, admin access, and servers.",
                "MFA and IAM reduce account takeover risk for privileged users.",
                "SIEM centralizes logs for alerting, auditing, and investigation.",
                "Offline backup protects recovery during ransomware incidents.",
              ].map((item, index) =>
                h("li", { key: item }, h("span", { className: "step-index" }, String(index + 1).padStart(2, "0")), h("span", null, item))
              )
            )
          )
        )
      )
    );
  }

  function archLine(x1, y1, x2, y2) {
    return h("line", { className: "diagram-line animated-line", markerEnd: "url(#arrow)", x1, y1, x2, y2 });
  }

  function archNode(item, active, onSelect) {
    return h(
      "g",
      { className: `arch-node ${active ? "active" : ""}`, key: item.key, onClick: () => onSelect(item), role: "button", tabIndex: "0" },
      h("rect", { className: `diagram-node ${item.variant || ""}`, height: item.height, rx: "10", width: item.width, x: item.x, y: item.y }),
      h("foreignObject", { height: "34", width: "34", x: item.x + 14, y: item.y + 18 }, h("div", { className: "svg-icon-box" }, h("i", { className: item.icon }))),
      h("text", { className: "diagram-label", x: item.x + 58, y: item.y + 33 }, item.title),
      h("text", { className: "diagram-small", x: item.x + 58, y: item.y + 55 }, item.subtitle)
    );
  }

  function AssessmentTable({ assessments, onReport }) {
    const [search, setSearch] = useState("");
    const [riskFilter, setRiskFilter] = useState("All");
    const normalizedSearch = search.trim().toLowerCase();
    const filteredAssessments = assessments.filter((assessment) => {
      const matchesRisk = riskFilter === "All" || assessment.risk_level === riskFilter;
      const searchable = `${assessment.organization_name} ${assessment.assessor_name} ${assessment.risk_level}`.toLowerCase();
      return matchesRisk && searchable.includes(normalizedSearch);
    });

    if (!assessments.length) {
      return h("div", { className: "empty-state" }, "No assessment records yet.");
    }

    return h(
      "div",
      { className: "register-shell" },
      h(
        "div",
        { className: "register-toolbar" },
        h(
          "div",
          { className: "register-search" },
          h("i", { className: "bi bi-search" }),
          h("input", {
            "aria-label": "Search assessments",
            onChange: (event) => setSearch(event.target.value),
            placeholder: "Search organization, assessor, risk...",
            type: "search",
            value: search,
          })
        ),
        h(
          "div",
          { className: "register-filter", role: "group", "aria-label": "Filter risk level" },
          ["All", "High", "Medium", "Low"].map((level) =>
            h(
              "button",
              {
                className: riskFilter === level ? "active" : "",
                key: level,
                onClick: () => setRiskFilter(level),
                type: "button",
              },
              level
            )
          )
        )
      ),
      filteredAssessments.length
        ? h(
            "div",
            { className: "table-responsive register-table-wrap" },
      h(
        "table",
        { className: "table table-hover align-middle pro-table" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "Organization"),
            h("th", null, "Assessor"),
            h("th", null, "Risk"),
            h("th", null, "Score"),
            h("th", null, "Date"),
            h("th", { className: "text-end" }, "Report")
          )
        ),
        h(
          "tbody",
          null,
                  filteredAssessments.map((assessment) =>
            h(
              "tr",
              { key: assessment.id },
              h(
                "td",
                null,
                h("div", { className: "table-title" }, h("i", { className: "bi bi-building-lock" }), h("span", null, assessment.organization_name))
              ),
              h("td", null, assessment.assessor_name),
              h("td", null, h("span", { className: `badge-risk ${assessment.risk_level.toLowerCase()}` }, assessment.risk_level)),
              h("td", null, h("strong", null, assessment.risk_score)),
              h("td", null, formatDate(assessment.created_at)),
              h(
                "td",
                { className: "text-end" },
                h(
                  "button",
                  { className: "btn btn-sm btn-outline-primary", onClick: () => onReport(assessment.id), type: "button" },
                  h("i", { className: "bi bi-file-earmark-text me-1" }),
                  "Generate"
                )
              )
            )
          )
        )
      )
          )
        : h(
            "div",
            { className: "empty-state compact" },
            h(
              "div",
              null,
              h("strong", null, "No matching assessments"),
              h("p", { className: "mb-0 mt-2" }, "Try a different search term or risk filter.")
            )
          )
    );
  }

  function PageHeader({ title, subtitle, action }) {
    return h(
      "div",
      { className: "page-header" },
      h("div", null, h("span", { className: "eyebrow" }, "Prototype 50%"), h("h1", null, title), h("p", null, subtitle)),
      action || null
    );
  }

  function AdminConsolePage({ currentUser, onUserUpdate }) {
    const [adminData, setAdminData] = useState({ users: [], audit_logs: [] });
    const [selectedId, setSelectedId] = useState(null);
    const [form, setForm] = useState({ username: "", display_name: "", password: "", admin_password: "" });
    const [message, setMessage] = useState("");
    const [error, setError] = useState("");
    const [loading, setLoading] = useState(false);

    useEffect(() => {
      loadAdminData();
    }, []);

    async function loadAdminData(nextSelectedId) {
      const data = await api.get("/api/admin/users");
      setAdminData(data);
      const selected = data.users.find((item) => item.id === (nextSelectedId || selectedId)) || data.users[0];
      if (selected) {
        selectUser(selected);
      }
      if (data.current_user) {
        onUserUpdate(data.current_user);
      }
    }

    function selectUser(user) {
      setSelectedId(user.id);
      setForm({
        username: user.username,
        display_name: user.display_name,
        password: "",
        admin_password: "",
      });
      setError("");
      setMessage("");
    }

    async function submit(event) {
      event.preventDefault();
      setLoading(true);
      setError("");
      setMessage("");
      try {
        const response = await api.post(`/api/admin/users/${selectedId}`, form);
        setMessage("User credentials updated securely.");
        if (response.current_user) {
          onUserUpdate(response.current_user);
        }
        await loadAdminData(selectedId);
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    }

    const selected = adminData.users.find((item) => item.id === selectedId);

    return h(
      "div",
      { className: "d-grid gap-4" },
      h(PageHeader, {
        title: "Admin Console",
        subtitle: "Secure user ID, display name, and password management",
      }),
      h(
        "div",
        { className: "row g-4" },
        h(
          "div",
          { className: "col-xl-4" },
          h(
            "section",
            { className: "panel panel-pad admin-user-list" },
            h("div", { className: "panel-mini-head mb-3" }, h("h2", { className: "section-title" }, "Users"), h("i", { className: "bi bi-people" })),
            adminData.users.map((user) =>
              h(
                "button",
                {
                  className: `admin-user-item ${selectedId === user.id ? "active" : ""}`,
                  key: user.id,
                  onClick: () => selectUser(user),
                  type: "button",
                },
                h("i", { className: user.is_admin ? "bi bi-person-fill-gear" : "bi bi-person" }),
                h("span", null, user.display_name),
                h("small", null, `${user.username} • ${user.role}`)
              )
            )
          )
        ),
        h(
          "div",
          { className: "col-xl-8" },
          h(
            "section",
            { className: "panel panel-pad admin-editor" },
            h("div", { className: "panel-mini-head mb-3" }, h("h2", { className: "section-title" }, selected ? `Edit ${selected.display_name}` : "Edit User"), h("i", { className: "bi bi-key" })),
            error && h("div", { className: "alert alert-danger" }, error),
            message && h("div", { className: "alert toast-alert" }, message),
            h(
              "form",
              { onSubmit: submit },
              h(
                "div",
                { className: "row g-3" },
                h(AdminField, {
                  id: "admin-username",
                  label: "User ID / Username",
                  value: form.username,
                  onChange: (value) => setForm({ ...form, username: value }),
                }),
                h(AdminField, {
                  id: "admin-display",
                  label: "Display Name",
                  value: form.display_name,
                  onChange: (value) => setForm({ ...form, display_name: value }),
                }),
                h(AdminField, {
                  id: "admin-password",
                  label: "New Password",
                  type: "password",
                  value: form.password,
                  placeholder: "Leave blank to keep current password",
                  onChange: (value) => setForm({ ...form, password: value }),
                }),
                h(AdminField, {
                  id: "admin-confirm",
                  label: "Admin Password Confirmation",
                  type: "password",
                  value: form.admin_password,
                  placeholder: "Required for username or password changes",
                  onChange: (value) => setForm({ ...form, admin_password: value }),
                })
              ),
              h(
                "div",
                { className: "admin-security-note" },
                h("i", { className: "bi bi-shield-lock" }),
                h("span", null, "Passwords are hashed on the server. Username/password changes require admin password confirmation.")
              ),
              h(
                "button",
                { className: "btn btn-primary mt-3", disabled: loading || !selected, type: "submit" },
                h("i", { className: "bi bi-save me-2" }),
                loading ? "Saving..." : "Save Secure Changes"
              )
            )
          )
        )
      ),
      h(
        "section",
        { className: "panel panel-pad audit-panel" },
        h("div", { className: "panel-mini-head mb-3" }, h("h2", { className: "section-title" }, "Admin Audit Log"), h("i", { className: "bi bi-journal-check" })),
        adminData.audit_logs.length
          ? h(
              "div",
              { className: "audit-list" },
              adminData.audit_logs.map((log) =>
                h(
                  "div",
                  { className: "audit-item", key: log.id },
                  h("span", null, formatDate(log.created_at)),
                  h("strong", null, log.action),
                  h("small", null, `${log.actor_username || "Unknown"} -> ${log.target_username || "Unknown"}`)
                )
              )
            )
          : h("div", { className: "empty-state compact" }, "No admin changes recorded yet.")
      )
    );
  }

  function AdminField({ id, label, onChange, placeholder, type, value }) {
    return h(
      "div",
      { className: "col-md-6" },
      h("label", { className: "form-label", htmlFor: id }, label),
      h("input", {
        className: "form-control pro-input",
        id,
        onChange: (event) => onChange(event.target.value),
        placeholder: placeholder || "",
        type: type || "text",
        value,
      })
    );
  }

  function calculateRisk(questions, answers) {
    const score = questions.reduce((total, question) => {
      return total + (answers[question.id] === "yes" ? 0 : question.weight);
    }, 0);

    if (score <= 25) {
      return { score, level: "Low" };
    }
    if (score <= 60) {
      return { score, level: "Medium" };
    }
    return { score, level: "High" };
  }

  function reportExecutiveSummary(report, coverage, missingCount) {
    if (report.risk_level === "High") {
      return `${report.organization_name} has critical exposure with ${missingCount} missing controls and ${coverage}% coverage. Immediate remediation is required before the environment is considered presentation-ready.`;
    }
    if (report.risk_level === "Medium") {
      return `${report.organization_name} has a moderate risk posture with ${coverage}% control coverage. Priority improvements should focus on identity, patching, backup, and awareness controls.`;
    }
    return `${report.organization_name} shows a stable security posture with ${coverage}% control coverage. Continue monitoring, testing backups, and reviewing access activity.`;
  }

  function buildPriorityPlan(report, questions) {
    const missing = missingControls(report, questions);
    const byId = Object.fromEntries(missing.map((item) => [item.id, item]));
    const plan = [];

    if (byId.mfa_enabled) {
      plan.push("Enable MFA for admin, email, VPN, and cloud accounts.");
    }
    if (byId.backup_available) {
      plan.push("Create tested backups and verify restore capability.");
    }
    if (byId.patch_management) {
      plan.push("Patch operating systems, browsers, servers, and network devices.");
    }
    if (byId.antivirus_installed) {
      plan.push("Deploy endpoint antivirus or EDR protection.");
    }
    if (byId.firewall_installed || byId.network_segmentation) {
      plan.push("Strengthen firewall rules and segment critical systems.");
    }
    if (byId.employee_training) {
      plan.push("Run phishing awareness training and reporting drills.");
    }

    return (plan.length ? plan : ["Maintain controls, monitor logs, and retest the assessment regularly."]).slice(0, 4);
  }

  function buildReportSummaryText(report, questions) {
    const missing = missingControls(report, questions);
    const coverage = controlCoverage(report, questions);
    const priorityPlan = buildPriorityPlan(report, questions);

    return [
      "Enterprise Security Assessment Report",
      `Organization: ${report.organization_name}`,
      `Assessor: ${report.assessor_name}`,
      `Date: ${formatDate(report.created_at)}`,
      `Risk Level: ${report.risk_level}`,
      `Risk Score: ${report.risk_score}`,
      `Security Health: ${healthScore(report.risk_score)} / 100`,
      `Coverage: ${coverage}%`,
      "",
      "Executive Summary:",
      reportExecutiveSummary(report, coverage, missing.length),
      "",
      "Priority Plan:",
      ...priorityPlan.map((item, index) => `${index + 1}. ${item}`),
      "",
      "Missing Controls:",
      ...(missing.length ? missing.map((item) => `- ${item.control}`) : ["- No missing controls"]),
      "",
      "Recommendations:",
      ...(report.recommendations || []).map((item) => `- ${item}`),
    ].join("\n");
  }

  function exportJsonReport(report, questions) {
    const payload = {
      generated_at: new Date().toISOString(),
      report,
      security_health: healthScore(report.risk_score),
      maturity: maturityLevel(healthScore(report.risk_score)).label,
      coverage: controlCoverage(report, questions),
      missing_controls: missingControls(report, questions),
      priority_plan: buildPriorityPlan(report, questions),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `security-report-${report.id}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  function scanTargetLabel(scan) {
    const value = scan?.final_url || scan?.normalized_url || scan?.target_url || "URL target";
    try {
      return new URL(value).hostname || value;
    } catch (_err) {
      return value;
    }
  }

  function scoreKey(category) {
    return {
      Phishing: "phishing",
      "Brute Force": "brute_force",
      Vulnerability: "vulnerability",
    }[category];
  }

  function findingCounts(findings) {
    return (findings || []).reduce(
      (counts, finding) => {
        if (finding.status === "fail") {
          counts.fail += 1;
        } else if (finding.status === "pass") {
          counts.pass += 1;
        } else if (finding.status === "info") {
          counts.info += 1;
        } else {
          counts.warn += 1;
        }
        return counts;
      },
      { fail: 0, warn: 0, pass: 0, info: 0 }
    );
  }

  function buildUrlScanSummaryText(scan) {
    const findings = scan.findings || [];
    const important = findings.filter((finding) => finding.status === "fail" || finding.severity === "High" || finding.severity === "Medium");

    return [
      "URL Security Scan Report",
      `Target: ${scan.target_url || scan.normalized_url}`,
      `Final URL: ${scan.final_url || "-"}`,
      `Generated: ${formatDate(scan.created_at)}`,
      `HTTP Status: ${scan.status_code || "N/A"}`,
      `Risk Level: ${scan.risk_level}`,
      `Overall Risk Score: ${scan.overall_score}`,
      `Phishing Score: ${scan.scores?.phishing ?? 0}`,
      `Brute Force Exposure Score: ${scan.scores?.brute_force ?? 0}`,
      `Vulnerability Score: ${scan.scores?.vulnerability ?? 0}`,
      "",
      "Method:",
      scan.methodology || "Passive URL, header, cookie, form, and content checks only.",
      "",
      "Priority Findings:",
      ...(important.length ? important.map((item) => `- [${item.severity}] ${item.title}: ${item.recommendation}`) : ["- No high-priority findings in the saved report."]),
      "",
      "All Findings:",
      ...findings.map((item) => `- ${item.category} | ${item.status.toUpperCase()} | ${item.title}`),
    ].join("\n");
  }

  function exportUrlScanJson(scan) {
    const payload = {
      generated_at: new Date().toISOString(),
      scan,
      finding_counts: findingCounts(scan.findings),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `url-security-report-${scan.id || Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  function downloadUrlScanPdf(scan) {
    const jsPdfFactory = window.jspdf && window.jspdf.jsPDF;
    if (!jsPdfFactory) {
      window.print();
      return;
    }

    const doc = new jsPdfFactory();
    let y = 18;
    const ensureSpace = (needed) => {
      if (y + needed > 282) {
        doc.addPage();
        y = 18;
      }
    };
    const line = (text, size = 10, indent = 14) => {
      doc.setFontSize(size);
      const lines = doc.splitTextToSize(text, 190 - indent);
      ensureSpace(lines.length * 6);
      doc.text(lines, indent, y);
      y += lines.length * 6;
    };

    doc.setFontSize(18);
    doc.text("URL Security Scan Report", 14, y);
    y += 12;
    line(`Target: ${scan.target_url || scan.normalized_url}`, 11);
    line(`Final URL: ${scan.final_url || "-"}`, 11);
    line(`Generated: ${formatDate(scan.created_at)}`, 11);
    y += 3;
    line(`Risk Level: ${scan.risk_level} | Overall Score: ${scan.overall_score}`, 13);
    line(`Scores: Phishing ${scan.scores?.phishing ?? 0}, Brute Force ${scan.scores?.brute_force ?? 0}, Vulnerability ${scan.scores?.vulnerability ?? 0}`, 10);
    y += 4;
    line("Methodology", 13);
    line(scan.methodology || "Passive URL, header, cookie, form, and content checks only.", 10, 16);

    ["Phishing", "Brute Force", "Vulnerability"].forEach((category) => {
      y += 4;
      line(category, 13);
      (scan.findings || [])
        .filter((finding) => finding.category === category)
        .forEach((finding) => {
          line(`[${finding.severity}] ${finding.title}`, 10, 16);
          line(finding.recommendation, 9, 18);
        });
    });

    doc.save(`url-security-report-${scan.id || Date.now()}.pdf`);
  }

  function healthScore(riskScore) {
    return Math.max(0, Math.min(100, 100 - riskScore));
  }

  function healthTone(score) {
    if (score >= 75) {
      return "safe";
    }
    if (score >= 45) {
      return "warning";
    }
    return "critical";
  }

  function maturityLevel(score) {
    if (score >= 85) {
      return { level: 4, label: "Level 4: Enterprise Ready" };
    }
    if (score >= 65) {
      return { level: 3, label: "Level 3: Secure" };
    }
    if (score >= 40) {
      return { level: 2, label: "Level 2: Protected" };
    }
    return { level: 1, label: "Level 1: Basic" };
  }

  function MaturityBadge({ score }) {
    const maturity = maturityLevel(score);
    return h(
      "div",
      { className: `maturity-badge level-${maturity.level}` },
      h("i", { className: "bi bi-layers" }),
      h("div", null, h("span", null, "Security Maturity"), h("strong", null, maturity.label))
    );
  }

  function downloadPdfReport(report, questions) {
    const missing = missingControls(report, questions);
    const recommendations = report.recommendations || buildPriorityPlan(report, questions);
    const coverage = controlCoverage(report, questions);
    const priorityPlan = buildPriorityPlan(report, questions);
    const jsPdfFactory = window.jspdf && window.jspdf.jsPDF;

    if (!jsPdfFactory) {
      window.print();
      return;
    }

    const doc = new jsPdfFactory();
    let y = 18;
    const ensureSpace = (needed) => {
      if (y + needed > 282) {
        doc.addPage();
        y = 18;
      }
    };
    doc.setFontSize(18);
    doc.text("Enterprise Security Assessment Report", 14, y);
    y += 12;
    doc.setFontSize(11);
    doc.text(`Organization: ${report.organization_name}`, 14, y);
    y += 7;
    doc.text(`Assessor: ${report.assessor_name}`, 14, y);
    y += 7;
    doc.text(`Generated: ${formatDate(report.created_at)}`, 14, y);
    y += 10;
    doc.setFontSize(14);
    doc.text(`Risk Level: ${report.risk_level}`, 14, y);
    y += 8;
    doc.text(`Risk Score: ${report.risk_score}`, 14, y);
    y += 8;
    doc.text(`Security Health: ${healthScore(report.risk_score)} / 100`, 14, y);
    y += 8;
    doc.text(`Maturity: ${maturityLevel(healthScore(report.risk_score)).label}`, 14, y);
    y += 12;
    doc.setFontSize(13);
    doc.text("Executive Summary", 14, y);
    y += 8;
    doc.setFontSize(10);
    doc.splitTextToSize(reportExecutiveSummary(report, coverage, missing.length), 180).forEach((line) => {
      ensureSpace(7);
      doc.text(line, 16, y);
      y += 6;
    });
    y += 4;
    doc.setFontSize(13);
    doc.text("Priority Plan", 14, y);
    y += 8;
    doc.setFontSize(10);
    priorityPlan.forEach((item, index) => {
      const lines = doc.splitTextToSize(`${index + 1}. ${item}`, 180);
      ensureSpace(lines.length * 6);
      doc.text(lines, 16, y);
      y += lines.length * 6;
    });
    y += 4;
    doc.setFontSize(13);
    doc.text("Assessment Results", 14, y);
    y += 8;
    doc.setFontSize(10);
    questions.forEach((question) => {
      ensureSpace(8);
      doc.text(`${question.label} ${report.answers[question.id] === "yes" ? "Yes" : "No"}`, 16, y);
      y += 6;
    });
    y += 4;
    doc.setFontSize(13);
    doc.text("Missing Controls", 14, y);
    y += 8;
    doc.setFontSize(10);
    (missing.length ? missing.map((item) => item.control) : ["No missing controls in the selected checklist."]).forEach((item) => {
      ensureSpace(8);
      doc.text(`- ${item}`, 16, y);
      y += 6;
    });
    y += 4;
    doc.setFontSize(13);
    doc.text("Security Recommendations", 14, y);
    y += 8;
    doc.setFontSize(10);
    recommendations.forEach((item) => {
      const lines = doc.splitTextToSize(`- ${item}`, 180);
      ensureSpace(lines.length * 6);
      doc.text(lines, 16, y);
      y += lines.length * 6;
    });
    doc.save(`security-report-${report.id}.pdf`);
  }

  function controlCoverage(report, questions) {
    if (!questions.length || !report?.answers) {
      return 0;
    }
    const passed = questions.filter((question) => report.answers[question.id] === "yes").length;
    return Math.round((passed / questions.length) * 100);
  }

  function missingControls(report, questions) {
    return questions.filter((question) => report.answers?.[question.id] === "no");
  }

  function formatDate(value) {
    if (!value) {
      return "-";
    }
    return new Date(value).toLocaleString([], {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  root.render(h(App));
})();
