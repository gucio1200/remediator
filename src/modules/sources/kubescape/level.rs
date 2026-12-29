use anyhow::anyhow;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn parse(text: &str) -> Option<Level> {
        [Level::Low, Level::Medium, Level::High, Level::Critical].into_iter().find(|level| level.name().eq_ignore_ascii_case(text.trim()))
    }

    pub fn from_score(score: f64) -> Option<Level> {
        match score {
            score if score >= 9.0 => Some(Level::Critical),
            score if score >= 7.0 => Some(Level::High),
            score if score >= 4.0 => Some(Level::Medium),
            score if score >= 1.0 => Some(Level::Low),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Level::Low => "Low",
            Level::Medium => "Medium",
            Level::High => "High",
            Level::Critical => "Critical",
        }
    }
}

pub fn minimum_severity(text: &str) -> anyhow::Result<Level> {
    Level::parse(text).ok_or_else(|| anyhow!("postureMinimumSeverity {text:?} is not Low, Medium, High or Critical"))
}
