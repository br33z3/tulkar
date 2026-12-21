use windows::Win32::System::Performance::{
    PDH_FMT_COUNTERVALUE, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
    PDH_MORE_DATA, PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData,
    PdhGetFormattedCounterArrayW, PdhGetFormattedCounterValue, PdhOpenQueryW,
};
use windows::core::{HSTRING, PCWSTR};

#[derive(Clone, Copy)]
pub struct Counter(Option<PDH_HCOUNTER>);

pub struct Query {
    handle: Option<PDH_HQUERY>,
}

unsafe impl Send for Query {}
unsafe impl Send for Counter {}

impl Query {
    pub fn new() -> Self {
        let mut handle = PDH_HQUERY::default();
        let status = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut handle) };
        Self {
            handle: (status == 0).then_some(handle),
        }
    }

    pub fn add(&self, path: &str) -> Counter {
        let Some(query) = self.handle else {
            return Counter(None);
        };
        let mut counter = PDH_HCOUNTER::default();
        let status =
            unsafe { PdhAddEnglishCounterW(query, &HSTRING::from(path), 0, &mut counter) };
        Counter((status == 0).then_some(counter))
    }

    pub fn collect(&self) {
        if let Some(query) = self.handle {
            unsafe {
                PdhCollectQueryData(query);
            }
        }
    }

    pub fn value(&self, counter: Counter) -> Option<f64> {
        let handle = counter.0?;
        let mut value = PDH_FMT_COUNTERVALUE::default();
        let status =
            unsafe { PdhGetFormattedCounterValue(handle, PDH_FMT_DOUBLE, None, &mut value) };
        if status != 0 || value.CStatus != 0 {
            return None;
        }
        let v = unsafe { value.Anonymous.doubleValue };
        v.is_finite().then_some(v)
    }

    pub fn array(&self, counter: Counter) -> Vec<(String, f64)> {
        let Some(handle) = counter.0 else {
            return Vec::new();
        };
        let mut size = 0u32;
        let mut count = 0u32;
        let status = unsafe {
            PdhGetFormattedCounterArrayW(handle, PDH_FMT_DOUBLE, &mut size, &mut count, None)
        };
        if status != PDH_MORE_DATA || size == 0 {
            return Vec::new();
        }
        let mut buffer = vec![0u64; (size as usize).div_ceil(8) + 1];
        let items = buffer.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
        let status = unsafe {
            PdhGetFormattedCounterArrayW(
                handle,
                PDH_FMT_DOUBLE,
                &mut size,
                &mut count,
                Some(items),
            )
        };
        if status != 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let item = unsafe { &*items.add(i) };
            if item.FmtValue.CStatus != 0 || item.szName.is_null() {
                continue;
            }
            let value = unsafe { item.FmtValue.Anonymous.doubleValue };
            if !value.is_finite() {
                continue;
            }
            let name = unsafe { item.szName.to_string() }.unwrap_or_default();
            out.push((name, value));
        }
        out
    }
}

impl Drop for Query {
    fn drop(&mut self) {
        if let Some(query) = self.handle.take() {
            unsafe {
                PdhCloseQuery(query);
            }
        }
    }
}
