from __future__ import annotations

from io import BytesIO
from typing import Optional

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.figure_factory as ff
import streamlit as st


st.set_page_config(
    page_title="Climate & Data Insights",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------- Visual design system ----------
THEMES = {
    "Aurora (teal + violet)": {
        "bg": "#071521", "panel": "#102536", "panel2": "#163247",
        "text": "#F2F8FC", "muted": "#A8BDCC", "accent": "#37E6C2",
        "accent2": "#A78BFA", "border": "#29485C",
        "plot": ["#37E6C2", "#A78BFA", "#FFB86B", "#FF6B9A", "#70B7FF", "#D5F36A"],
    },
    "Electric (blue + orange)": {
        "bg": "#0A1020", "panel": "#151F35", "panel2": "#202E4A",
        "text": "#F5F7FF", "muted": "#AAB6D0", "accent": "#4CC9F0",
        "accent2": "#FF9F43", "border": "#344565",
        "plot": ["#4CC9F0", "#FF9F43", "#B8F36B", "#C084FC", "#FF6B81", "#F9E65C"],
    },
    "Forest (emerald + lime)": {
        "bg": "#0B1712", "panel": "#14271E", "panel2": "#1D382B",
        "text": "#F1FAF4", "muted": "#AFC8B8", "accent": "#54E39A",
        "accent2": "#D2F36B", "border": "#315541",
        "plot": ["#54E39A", "#D2F36B", "#62C5F2", "#FFB86B", "#C49BFF", "#FF7895"],
    },
    "Light (indigo + coral)": {
        "bg": "#F2F5FA", "panel": "#FFFFFF", "panel2": "#E8EDF7",
        "text": "#17233B", "muted": "#596780", "accent": "#4338CA",
        "accent2": "#F97360", "border": "#D5DDEC",
        "plot": ["#4338CA", "#F97360", "#0891B2", "#65A30D", "#A855F7", "#D97706"],
    },
}

# ---------- Data loading ----------

@st.cache_data(show_spinner=False)
def make_sample_data() -> pd.DataFrame:
    """Small climate-themed fallback dataset; generated deterministically."""
    rng = np.random.default_rng(42)
    years = np.arange(2010, 2025)
    countries = ["India", "USA", "UK", "Brazil", "Australia", "Japan"]
    rows = []
    for country in countries:
        base_temp = rng.uniform(12, 27)
        base_co2 = rng.uniform(1.5, 12)
        for year in years:
            elapsed = year - years[0]
            rows.append({
                "Year": int(year),
                "Country": country,
                "Avg Temperature (°C)": round(base_temp + 0.035 * elapsed + rng.normal(0, 0.45), 2),
                "CO2 Emissions (Tons/Capita)": round(max(0.2, base_co2 - 0.025 * elapsed + rng.normal(0, 0.25)), 2),
                "Sea Level Rise (mm)": round(2.1 + 0.055 * elapsed + rng.normal(0, 0.18), 2),
                "Rainfall (mm)": int(max(250, rng.normal(1100, 280))),
                "Population": int(rng.integers(8_000_000, 1_400_000_000)),
                "Renewable Energy (%)": round(float(np.clip(rng.normal(28 + elapsed * 0.7, 9), 2, 85)), 1),
                "Extreme Weather Events": int(rng.poisson(7 + elapsed * 0.12)),
                "Forest Area (%)": round(float(np.clip(rng.normal(34 - elapsed * 0.08, 12), 4, 78)), 1),
            })
    return pd.DataFrame(rows)


@st.cache_data(show_spinner="Reading your data...")
def load_uploaded_data(file_bytes: bytes, filename: str) -> pd.DataFrame:
    """Read CSV or Excel data from uploaded bytes."""
    suffix = filename.lower().rsplit(".", 1)[-1]
    buffer = BytesIO(file_bytes)
    if suffix == "csv":
        try:
            return pd.read_csv(buffer)
        except UnicodeDecodeError:
            buffer.seek(0)
            return pd.read_csv(buffer, encoding="latin-1")
    if suffix in {"xlsx", "xls"}:
        return pd.read_excel(buffer)
    raise ValueError("Unsupported file type. Please upload a CSV or Excel file.")


@st.cache_data(show_spinner=False)
def profile_data(data: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Return column profile and descriptive statistics."""
    profile = pd.DataFrame({
        "Data type": data.dtypes.astype(str),
        "Missing": data.isna().sum(),
        "Missing (%)": (data.isna().mean() * 100).round(1),
        "Unique values": data.nunique(dropna=True),
    })
    numeric_summary = data.select_dtypes(include=np.number).describe().T
    return profile, numeric_summary


def prepare_datetime_columns(data: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    """Convert likely date columns and return their names."""
    result = data.copy()
    date_columns = []
    for column in result.columns:
        if pd.api.types.is_datetime64_any_dtype(result[column]):
            date_columns.append(column)
            continue
        name_suggests_date = any(token in str(column).lower() for token in ("date", "time", "timestamp"))
        if result[column].dtype == "object" and name_suggests_date:
            converted = pd.to_datetime(result[column], errors="coerce")
            if converted.notna().mean() >= 0.6:
                result[column] = converted
                date_columns.append(column)
    return result, date_columns


# ---------- Filtering ----------

def apply_sidebar_filters(data: pd.DataFrame, date_columns: list[str]) -> pd.DataFrame:
    filtered = data.copy()
    st.sidebar.header("🔎 Filters")

    categorical_columns = [
        col for col in filtered.select_dtypes(include=["object", "category", "bool"]).columns
        if 1 < filtered[col].nunique(dropna=True) <= 100
    ]
    with st.sidebar.expander("Categorical filters", expanded=True):
        for column in categorical_columns:
            values = sorted(filtered[column].dropna().unique().tolist(), key=lambda x: str(x))
            selected = st.multiselect(
                f"{column}",
                options=values,
                default=values,
                key=f"cat_{column}",
            )
            if len(selected) < len(values):
                filtered = filtered[filtered[column].isin(selected)]

    numeric_columns = filtered.select_dtypes(include=np.number).columns.tolist()
    with st.sidebar.expander("Numeric ranges", expanded=True):
        for column in numeric_columns:
            series = pd.to_numeric(filtered[column], errors="coerce").dropna()
            if series.empty:
                continue
            low, high = float(series.min()), float(series.max())
            if low == high:
                st.caption(f"{column}: {low:g} (constant)")
                continue
            selected_range = st.slider(
                f"{column}",
                min_value=low,
                max_value=high,
                value=(low, high),
                key=f"num_{column}",
            )
            filtered = filtered[filtered[column].between(selected_range[0], selected_range[1])]

    if date_columns:
        with st.sidebar.expander("Date range", expanded=True):
            date_col = st.selectbox("Date column", date_columns)
            valid_dates = pd.to_datetime(filtered[date_col], errors="coerce").dropna()
            if not valid_dates.empty:
                min_date, max_date = valid_dates.min().date(), valid_dates.max().date()
                selected_dates = st.date_input(
                    "Choose date range",
                    value=(min_date, max_date),
                    min_value=min_date,
                    max_value=max_date,
                    key="date_range",
                )
                if isinstance(selected_dates, (tuple, list)) and len(selected_dates) == 2:
                    start, end = selected_dates
                    dates = pd.to_datetime(filtered[date_col], errors="coerce").dt.date
                    filtered = filtered[dates.between(start, end)]
    return filtered


# ---------- Automated insights ----------

@st.cache_data(show_spinner=False)
def generate_insights(data: pd.DataFrame) -> list[str]:
    insights: list[str] = []
    if data.empty:
        return ["No rows match the current filters. Adjust the sidebar filters to continue."]

    missing_total = int(data.isna().sum().sum())
    missing_pct = (missing_total / max(data.shape[0] * data.shape[1], 1)) * 100
    if missing_total:
        worst_col = data.isna().sum().idxmax()
        insights.append(
            f"Missing data: {missing_total:,} cells ({missing_pct:.1f}% of all cells) are missing. "
            f"'{worst_col}' has the most missing values ({int(data[worst_col].isna().sum()):,})."
        )
    else:
        insights.append("Data quality: no missing cells were found in the filtered dataset.")

    categorical = data.select_dtypes(include=["object", "category", "bool"]).columns.tolist()
    if categorical:
        col = categorical[0]
        counts = data[col].value_counts(dropna=True)
        if not counts.empty:
            share = counts.iloc[0] / len(data) * 100
            insights.append(
                f"Top category: '{counts.index[0]}' in **{col}** leads with "
                f"{int(counts.iloc[0]):,} rows ({share:.1f}% of filtered rows)."
            )

    numeric = data.select_dtypes(include=np.number)
    if numeric.shape[1] >= 2:
        corr = numeric.corr(min_periods=3)
        pairs = corr.where(np.triu(np.ones(corr.shape), k=1).astype(bool)).stack()
        pairs = pairs.dropna()
        if not pairs.empty:
            strongest = pairs.abs().idxmax()
            value = float(pairs.loc[strongest])
            direction = "positive" if value > 0 else "negative"
            insights.append(
                f"Strongest linear relationship: **{strongest[0]}** and **{strongest[1]}** "
                f"have a {direction} correlation of **{value:.2f}**. Correlation does not imply causation."
            )

        outlier_candidates = []
        for col in numeric.columns:
            series = numeric[col].dropna()
            if len(series) < 4:
                continue
            q1, q3 = series.quantile([0.25, 0.75])
            iqr = q3 - q1
            if iqr > 0:
                count = int(((series < q1 - 1.5 * iqr) | (series > q3 + 1.5 * iqr)).sum())
                if count:
                    outlier_candidates.append((col, count))
        if outlier_candidates:
            col, count = max(outlier_candidates, key=lambda item: item[1])
            insights.append(
                f"Potential outliers: **{col}** has {count:,} values outside the 1.5×IQR fences. "
                "Review these observations before drawing conclusions."
            )
        else:
            insights.append("Outlier scan: no 1.5×IQR outliers were detected in numeric columns.")

    date_cols = [
        c for c in data.columns
        if pd.api.types.is_datetime64_any_dtype(data[c])
    ]
    if date_cols and numeric.shape[1]:
        date_col = date_cols[0]
        metric = numeric.columns[0]
        trend = data[[date_col, metric]].dropna().sort_values(date_col)
        if len(trend) >= 2:
            first, last = float(trend[metric].iloc[0]), float(trend[metric].iloc[-1])
            change = last - first
            direction = "increased" if change > 0 else "decreased" if change < 0 else "remained stable"
            insights.append(
                f"Time trend: **{metric}** {direction} by {abs(change):.2f} "
                f"from {trend[date_col].iloc[0].date()} to {trend[date_col].iloc[-1].date()} "
                "(first and last available observations)."
            )
    return insights


# ---------- Main app ----------

def main() -> None:
    with st.sidebar:
        st.markdown("## 🎨 Dashboard studio")
        theme_name = st.selectbox("Colour theme", list(THEMES.keys()), index=0)
        theme = THEMES[theme_name]
        st.caption("Switch palettes instantly. Charts and interface accents update together.")

    px.defaults.template = "plotly_dark" if theme_name != "Light (indigo + coral)" else "plotly_white"
    px.defaults.color_discrete_sequence = theme["plot"]

    st.markdown(
        f"""
        <style>
        :root {{
            --bg: {theme['bg']};
            --panel: {theme['panel']};
            --panel2: {theme['panel2']};
            --ink: {theme['text']};
            --muted: {theme['muted']};
            --accent: {theme['accent']};
            --accent2: {theme['accent2']};
            --edge: {theme['border']};
        }}
        .stApp {{ background: var(--bg); color: var(--ink); }}
        [data-testid="stHeader"] {{ background: transparent; }}
        [data-testid="stSidebar"] {{
            background: linear-gradient(180deg, var(--panel), var(--bg));
            border-right: 1px solid var(--edge);
        }}
        [data-testid="stSidebar"] * {{ color: var(--ink); }}
        .block-container {{ padding-top: 2rem; padding-bottom: 3rem; max-width: 1600px; }}
        h1 {{
            font-size: clamp(2rem, 4vw, 3.25rem) !important;
            font-weight: 850 !important; letter-spacing: -1.5px;
            background: linear-gradient(90deg, var(--accent), var(--accent2));
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }}
        h2, h3, h4 {{ color: var(--ink) !important; letter-spacing: -.35px; }}
        p, label, .stCaption {{ color: var(--muted); }}
        [data-testid="stMetric"] {{
            background: linear-gradient(145deg, var(--panel2), var(--panel));
            border: 1px solid var(--edge); border-radius: 16px;
            padding: 17px 19px; box-shadow: 0 8px 24px rgba(0,0,0,.12);
        }}
        [data-testid="stMetricLabel"] {{ color: var(--muted) !important; font-weight: 650; }}
        [data-testid="stMetricValue"] {{ color: var(--accent) !important; font-weight: 800; }}
        [data-testid="stMetricDelta"] {{ font-weight: 650; }}
        div[data-testid="stTabs"] button {{
            border-radius: 10px 10px 0 0; font-weight: 700;
        }}
        div[data-testid="stTabs"] button[aria-selected="true"] {{
            color: var(--accent) !important; border-bottom-color: var(--accent) !important;
        }}
        .stButton > button, .stDownloadButton > button {{
            background: linear-gradient(100deg, var(--accent), var(--accent2));
            color: #071521; border: 0; border-radius: 11px;
            font-weight: 800; padding: .65rem 1rem;
        }}
        .stButton > button:hover, .stDownloadButton > button:hover {{
            filter: brightness(1.08); transform: translateY(-1px);
        }}
        [data-testid="stDataFrame"], [data-testid="stPlotlyChart"] {{
            border: 1px solid var(--edge); border-radius: 14px; overflow: hidden;
        }}
        [data-testid="stExpander"] {{
            border: 1px solid var(--edge); border-radius: 12px;
        }}
        [data-testid="stAlert"] {{ border-radius: 12px; }}
        .hero {{
            background: linear-gradient(115deg, var(--panel2), var(--panel));
            border: 1px solid var(--edge); border-radius: 20px;
            padding: 24px 28px; margin: 4px 0 24px 0;
        }}
        .hero-kicker {{ color: var(--accent); font-size: .78rem; font-weight: 850;
            letter-spacing: 2px; text-transform: uppercase; }}
        .hero-copy {{ color: var(--muted); margin: 6px 0 0 0; font-size: 1rem; }}
        </style>
        <div class="hero">
          <div class="hero-kicker">CLIMATE INTELLIGENCE • DATA EXPLORER</div>
          <h1>🌍 Climate &amp; Data Insights</h1>
          <p class="hero-copy">Turn raw records into clear signals. Explore, compare, discover and export.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.header("📂 Data source")
        uploaded_file = st.file_uploader(
            "Upload CSV or Excel",
            type=["csv", "xlsx", "xls"],
            help="Supported formats: .csv, .xlsx, .xls",
        )

    try:
        if uploaded_file is not None:
            raw_data = load_uploaded_data(uploaded_file.getvalue(), uploaded_file.name)
            source_label = uploaded_file.name
        else:
            raw_data = make_sample_data()
            source_label = "Built-in climate sample dataset"
    except Exception as exc:
        st.error(f"Could not load the selected file: {exc}")
        st.info("Check that the file is a valid CSV or Excel workbook, then upload it again.")
        return

    if raw_data.empty or len(raw_data.columns) == 0:
        st.warning("The selected dataset is empty or has no columns.")
        return

    data, date_columns = prepare_datetime_columns(raw_data)
    st.sidebar.success(f"Loaded: {source_label}")
    st.sidebar.caption(f"{len(data):,} rows × {len(data.columns):,} columns")

    filtered = apply_sidebar_filters(data, date_columns)

    # Overview and KPIs
    st.subheader("📌 Dataset overview")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Rows", f"{len(filtered):,}", delta=f"{len(filtered) - len(data):+,} vs. source")
    m2.metric("Columns", f"{filtered.shape[1]:,}")
    m3.metric("Missing cells", f"{int(filtered.isna().sum().sum()):,}")
    m4.metric("Duplicate rows", f"{int(filtered.duplicated().sum()):,}")

    numeric_cols = filtered.select_dtypes(include=np.number).columns.tolist()
    if numeric_cols and not filtered.empty:
        st.markdown("#### Key numeric metrics")
        metric_cols = st.columns(min(4, len(numeric_cols)))
        for index, column in enumerate(numeric_cols[:4]):
            series = filtered[column].dropna()
            if series.empty:
                metric_cols[index].metric(column, "—")
            else:
                metric_cols[index].metric(
                    column,
                    f"{series.mean():,.2f}",
                    help=f"Mean: {series.mean():,.2f} | Min: {series.min():,.2f} | Max: {series.max():,.2f}",
                )
        if len(numeric_cols) > 4:
            st.caption("Additional numeric columns are available in the analysis and chart selectors.")

    overview_tab, charts_tab, insights_tab, export_tab = st.tabs(
        ["📋 Data overview", "📈 Visual analysis", "💡 Automated insights", "⬇️ Export"]
    )

    with overview_tab:
        st.markdown("#### Column profile")
        profile, numeric_summary = profile_data(filtered)
        st.dataframe(profile, use_container_width=True)
        if not numeric_summary.empty:
            st.markdown("#### Numeric summary")
            st.dataframe(numeric_summary, use_container_width=True)
        st.markdown("#### Data preview")
        st.dataframe(filtered.head(100), use_container_width=True)
        st.caption("Preview limited to the first 100 filtered rows.")

    with charts_tab:
        if filtered.empty:
            st.info("No data is available for charts. Adjust the filters in the sidebar.")
        else:
            st.markdown("#### 1. Distribution histogram")
            if numeric_cols:
                hist_col = st.selectbox("Numeric column", numeric_cols, key="hist_col")
                fig = px.histogram(
                    filtered, x=hist_col, nbins=30, marginal="box",
                    title=f"Distribution of {hist_col}",
                )
                fig.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color=theme["text"], family="Inter, sans-serif"),
                    title_font=dict(size=18),
                    margin=dict(l=12, r=12, t=55, b=12),
                    hoverlabel=dict(bgcolor=theme["panel"], font_color=theme["text"]),
                    legend_title_text="",
                )
                fig.update_xaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                fig.update_yaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("A histogram requires at least one numeric column.")

            st.markdown("#### 2. Category comparison")
            cat_cols = filtered.select_dtypes(include=["object", "category", "bool"]).columns.tolist()
            if cat_cols:
                c1, c2 = st.columns(2)
                with c1:
                    category_col = st.selectbox("Category column", cat_cols, key="bar_category")
                with c2:
                    bar_metric_options = ["Record count"] + numeric_cols
                    bar_metric = st.selectbox("Bar value", bar_metric_options, key="bar_metric")
                if bar_metric == "Record count":
                    bar_data = filtered[category_col].value_counts(dropna=False).head(30).rename_axis(category_col).reset_index(name="Count")
                    y_col = "Count"
                else:
                    bar_data = filtered.groupby(category_col, dropna=False)[bar_metric].mean().reset_index()
                    bar_data = bar_data.sort_values(bar_metric, ascending=False).head(30)
                    y_col = bar_metric
                fig = px.bar(bar_data, x=category_col, y=y_col, title=f"{y_col} by {category_col}", color=category_col, color_discrete_sequence=theme["plot"])
                fig.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color=theme["text"], family="Inter, sans-serif"),
                    title_font=dict(size=18),
                    margin=dict(l=12, r=12, t=55, b=12),
                    hoverlabel=dict(bgcolor=theme["panel"], font_color=theme["text"]),
                    legend_title_text="",
                )
                fig.update_xaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                fig.update_yaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("A category bar chart requires a categorical column.")

            st.markdown("#### 3. Time-series trend")
            if date_columns and numeric_cols:
                t1, t2 = st.columns(2)
                with t1:
                    trend_date = st.selectbox("Date column", date_columns, key="trend_date")
                with t2:
                    trend_metric = st.selectbox("Metric", numeric_cols, key="trend_metric")
                trend_data = (
                    filtered[[trend_date, trend_metric]]
                    .dropna()
                    .groupby(trend_date, as_index=False)[trend_metric].mean()
                    .sort_values(trend_date)
                )
                fig = px.line(
                    trend_data, x=trend_date, y=trend_metric, markers=True,
                    title=f"{trend_metric} over time",
                )
                fig.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color=theme["text"], family="Inter, sans-serif"),
                    title_font=dict(size=18),
                    margin=dict(l=12, r=12, t=55, b=12),
                    hoverlabel=dict(bgcolor=theme["panel"], font_color=theme["text"]),
                    legend_title_text="",
                )
                fig.update_xaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                fig.update_yaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                st.plotly_chart(fig, use_container_width=True)
            elif "Year" in filtered.columns and pd.api.types.is_numeric_dtype(filtered["Year"]) and numeric_cols:
                trend_metric = st.selectbox(
                    "Metric (using Year as time axis)",
                    [c for c in numeric_cols if c != "Year"] or numeric_cols,
                    key="year_trend_metric",
                )
                trend_data = filtered.groupby("Year", as_index=False)[trend_metric].mean().sort_values("Year")
                fig = px.line(trend_data, x="Year", y=trend_metric, markers=True, title=f"{trend_metric} by Year")
                fig.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color=theme["text"], family="Inter, sans-serif"),
                    title_font=dict(size=18),
                    margin=dict(l=12, r=12, t=55, b=12),
                    hoverlabel=dict(bgcolor=theme["panel"], font_color=theme["text"]),
                    legend_title_text="",
                )
                fig.update_xaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                fig.update_yaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No datetime column was detected. Add a date/time column to enable a time-series chart.")

            st.markdown("#### 4. Correlation heatmap")
            if len(numeric_cols) >= 2:
                corr = filtered[numeric_cols].corr()
                fig = px.imshow(
                    corr, text_auto=".2f", aspect="auto", color_continuous_scale="RdBu_r",
                    zmin=-1, zmax=1, title="Pearson correlation matrix",
                )
                fig.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color=theme["text"], family="Inter, sans-serif"),
                    title_font=dict(size=18),
                    margin=dict(l=12, r=12, t=55, b=12),
                    hoverlabel=dict(bgcolor=theme["panel"], font_color=theme["text"]),
                    legend_title_text="",
                )
                fig.update_xaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                fig.update_yaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("A correlation heatmap requires at least two numeric columns.")

            st.markdown("#### Custom X/Y chart")
            if filtered.shape[1] >= 2:
                x_options = filtered.columns.tolist()
                x_axis = st.selectbox("X-axis", x_options, key="custom_x")
                y_options = [c for c in filtered.columns if c != x_axis]
                y_axis = st.selectbox("Y-axis", y_options, key="custom_y")
                chart_type = st.selectbox("Chart type", ["Scatter", "Line", "Bar"], key="custom_type")
                custom_data = filtered[[x_axis, y_axis]].dropna()
                if chart_type == "Scatter":
                    fig = px.scatter(custom_data, x=x_axis, y=y_axis, title=f"{y_axis} vs. {x_axis}", color_discrete_sequence=theme["plot"])
                elif chart_type == "Line":
                    fig = px.line(custom_data.sort_values(x_axis), x=x_axis, y=y_axis, markers=True, color_discrete_sequence=theme["plot"])
                else:
                    grouped = custom_data.groupby(x_axis, as_index=False)[y_axis].mean().head(50)
                    fig = px.bar(grouped, x=x_axis, y=y_axis, title=f"Average {y_axis} by {x_axis}", color_discrete_sequence=theme["plot"])
                fig.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color=theme["text"], family="Inter, sans-serif"),
                    title_font=dict(size=18),
                    margin=dict(l=12, r=12, t=55, b=12),
                    hoverlabel=dict(bgcolor=theme["panel"], font_color=theme["text"]),
                    legend_title_text="",
                )
                fig.update_xaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                fig.update_yaxes(showgrid=True, gridcolor=theme["border"], zerolinecolor=theme["border"])
                st.plotly_chart(fig, use_container_width=True)

    with insights_tab:
        st.markdown("#### Findings from the filtered data")
        for insight in generate_insights(filtered):
            st.markdown(f"- {insight}")
        st.caption("Automated findings are exploratory signals. Validate data quality and domain context before making decisions.")

    with export_tab:
        st.markdown("#### Download filtered dataset")
        st.write(f"Your current filters leave **{len(filtered):,} rows**.")
        csv_bytes = filtered.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            "⬇️ Download filtered data as CSV",
            data=csv_bytes,
            file_name="filtered_data.csv",
            mime="text/csv",
            disabled=filtered.empty,
            use_container_width=True,
        )
        if filtered.empty:
            st.warning("The filtered dataset is empty; there is nothing to export.")


if __name__ == "__main__":
    main()
