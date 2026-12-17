use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString};

/// Canonical asset path of the multi-resolution Windows icon.
pub const ICON_ASSET_PATH: &str = "brand/aropass.ico";

/// Embedded `assets/aropass.ico`, materialized next to the preferences by the
/// system-tray resident mode.
pub const AROPASS_ICO_BYTES: &[u8] = include_bytes!("../assets/aropass.ico");

pub struct AropassAssets;

impl AssetSource for AropassAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        match path {
            "brand/aropass-shield-mono.svg" => Ok(Some(Cow::Borrowed(include_bytes!(
                "../assets/aropass-shield-mono.svg"
            )))),
            "brand/aropass-check-mono.svg" => Ok(Some(Cow::Borrowed(include_bytes!(
                "../assets/aropass-check-mono.svg"
            )))),
            "brand/win-minimize.svg" => Ok(Some(Cow::Borrowed(include_bytes!(
                "../assets/win-minimize.svg"
            )))),
            "brand/win-maximize.svg" => Ok(Some(Cow::Borrowed(include_bytes!(
                "../assets/win-maximize.svg"
            )))),
            "brand/win-close.svg" => Ok(Some(Cow::Borrowed(include_bytes!(
                "../assets/win-close.svg"
            )))),
            ICON_ASSET_PATH => Ok(Some(Cow::Borrowed(AROPASS_ICO_BYTES))),
            _ => gpui_kit::assets::AllAssets.load(path),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        match path {
            "brand" | "brand/" => Ok(vec![
                "brand/aropass-shield-mono.svg".into(),
                "brand/aropass-check-mono.svg".into(),
                "brand/win-minimize.svg".into(),
                "brand/win-maximize.svg".into(),
                "brand/win-close.svg".into(),
                ICON_ASSET_PATH.into(),
            ]),
            _ => gpui_kit::assets::AllAssets.list(path),
        }
    }
}
