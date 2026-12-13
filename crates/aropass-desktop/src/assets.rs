use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString};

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
            _ => gpui_kit::assets::AllAssets.load(path),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        match path {
            "brand" | "brand/" => Ok(vec![
                "brand/aropass-shield-mono.svg".into(),
                "brand/aropass-check-mono.svg".into(),
            ]),
            _ => gpui_kit::assets::AllAssets.list(path),
        }
    }
}
