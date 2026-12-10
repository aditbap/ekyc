//! Indonesian National Identity Number (NIK) structural parser and cross-checker.
//!
//! Pure, I/O-free, and WASM-compatible implementation written from the 16-digit
//! Indonesian NIK specification (`PP KK CC DDMMYY NNNN`).

use crate::reason::ReasonCode;
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use time::{Date, Month};

/// Gender encoded in an Indonesian NIK (`DD > 40` for female).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gender {
    /// Male (`DD` in `01..=31`).
    Male,
    /// Female (`DD` in `41..=71`, i.e., `day + 40`).
    Female,
}

impl Gender {
    /// Indonesian KTP printed gender string (`LAKI-LAKI` or `PEREMPUAN`).
    #[must_use]
    pub const fn as_ktp_str(self) -> &'static str {
        match self {
            Self::Male => "LAKI-LAKI",
            Self::Female => "PEREMPUAN",
        }
    }
}

impl fmt::Display for Gender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Male => "male",
            Self::Female => "female",
        })
    }
}

/// Errors returned by [`parse_nik`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NikError {
    /// Input is not exactly 16 ASCII digits.
    #[error("NIK must be 16 ASCII digits")]
    Format,

    /// Encoded day/month/year cannot form a valid calendar date in 1900 or 2000 century.
    #[error("NIK birth date is invalid")]
    BirthDate,

    /// Province (`PP`), regency (`PPKK`), or district (`PPKKCC`) code does not exist.
    #[error("unknown region code: {0}")]
    Region(String),

    /// Serial suffix (`NNNN`) is `0000`.
    #[error("NIK serial number cannot be 0000")]
    Serial,
}

/// Parsed fields extracted from a structurally valid 16-digit NIK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NikInfo {
    /// 2-digit province code (`PP`).
    pub province: String,
    /// 4-digit regency/city code (`PPKK`).
    pub regency: String,
    /// 6-digit district code (`PPKKCC`).
    pub district: String,
    /// Day of birth (`1..=31`, after subtracting 40 for females).
    pub day: u8,
    /// Month of birth (`1..=12`).
    pub month: u8,
    /// Two-digit birth year (`0..=99`); century (`1900` or `2000`) is resolved by the caller.
    pub yy: u8,
    /// `true` when `DD > 40`.
    pub is_female: bool,
    /// Decoded gender.
    pub gender: Gender,
    /// 4-digit serial suffix (`0001..=9999`).
    pub serial: String,
}

impl NikInfo {
    /// Resolve the birth date in a specific four-digit `century` base (`1900` or `2000`), if valid.
    #[must_use]
    pub fn birth_date_in_century(&self, century: i32) -> Option<Date> {
        let month = Month::try_from(self.month).ok()?;
        Date::from_calendar_date(century + i32::from(self.yy), month, self.day).ok()
    }
}

/// Lookup abstraction for Indonesian administrative region codes (current + historical).
pub trait RegionLookup {
    /// Returns `true` if `code` (`PP`, `PPKK`, or `PPKKCC`) exists in any supported version.
    fn exists(&self, code: &str) -> bool;
}

impl<T: RegionLookup + ?Sized> RegionLookup for &T {
    fn exists(&self, code: &str) -> bool {
        (*self).exists(code)
    }
}

/// Result of cross-checking a parsed [`NikInfo`] against printed KTP document fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NikCrossCheck {
    /// Whether `printed_dob` matched (`None` if omitted).
    pub dob_matches: Option<bool>,
    /// Whether `printed_gender` matched (`None` if omitted).
    pub gender_matches: Option<bool>,
    /// Whether `printed_province_code` and `printed_regency_code` matched (`None` if both omitted).
    pub address_matches: Option<bool>,
    /// Reason codes for any detected mismatches.
    pub reason_codes: Vec<ReasonCode>,
}

impl NikCrossCheck {
    /// Returns `true` if all provided printed fields match the NIK.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        self.reason_codes.is_empty()
    }
}

fn parse_two_digits(slice: &str) -> Result<u8, NikError> {
    slice.parse::<u8>().map_err(|_| NikError::Format)
}

/// Validate and parse a 16-digit Indonesian NIK against `regions`.
pub fn parse_nik(s: &str, regions: &(impl RegionLookup + ?Sized)) -> Result<NikInfo, NikError> {
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NikError::Format);
    }

    let province = &s[0..2];
    let regency = &s[0..4];
    let district = &s[0..6];

    for code in [province, regency, district] {
        if !regions.exists(code) {
            return Err(NikError::Region(code.to_owned()));
        }
    }

    let dd = parse_two_digits(&s[6..8])?;
    let mm = parse_two_digits(&s[8..10])?;
    let yy = parse_two_digits(&s[10..12])?;

    let is_female = dd > 40;
    let day = if is_female { dd - 40 } else { dd };
    let gender = if is_female {
        Gender::Female
    } else {
        Gender::Male
    };

    let Ok(month) = Month::try_from(mm) else {
        return Err(NikError::BirthDate);
    };
    let valid_date = [1900_i32, 2000_i32]
        .iter()
        .any(|&century| Date::from_calendar_date(century + i32::from(yy), month, day).is_ok());
    if !valid_date {
        return Err(NikError::BirthDate);
    }

    let serial = &s[12..16];
    if serial == "0000" {
        return Err(NikError::Serial);
    }

    Ok(NikInfo {
        province: province.to_owned(),
        regency: regency.to_owned(),
        district: district.to_owned(),
        day,
        month: mm,
        yy,
        is_female,
        gender,
        serial: serial.to_owned(),
    })
}

/// Cross-check parsed NIK fields against printed KTP document metadata.
///
/// Any provided field that contradicts `info` appends the corresponding
/// [`ReasonCode`] (`NikDobMismatch`, `NikGenderMismatch`, `NikAddressMismatch`).
#[must_use]
pub fn cross_check(
    info: &NikInfo,
    printed_dob: Option<Date>,
    printed_gender: Option<Gender>,
    printed_province_code: Option<&str>,
    printed_regency_code: Option<&str>,
) -> NikCrossCheck {
    let mut reason_codes = Vec::new();

    let dob_matches = printed_dob.map(|dob| {
        let year_ok =
            dob.year() == 1900 + i32::from(info.yy) || dob.year() == 2000 + i32::from(info.yy);
        let matches = year_ok && u8::from(dob.month()) == info.month && dob.day() == info.day;
        if !matches {
            reason_codes.push(ReasonCode::NikDobMismatch);
        }
        matches
    });

    let gender_matches = printed_gender.map(|gender| {
        let matches = gender == info.gender;
        if !matches {
            reason_codes.push(ReasonCode::NikGenderMismatch);
        }
        matches
    });

    let prov_ok = printed_province_code.map(|p| p.trim() == info.province);
    let reg_ok = printed_regency_code.map(|r| r.trim() == info.regency);
    let address_matches = match (prov_ok, reg_ok) {
        (None, None) => None,
        (a, b) => {
            let matches = a.unwrap_or(true) && b.unwrap_or(true);
            if !matches {
                reason_codes.push(ReasonCode::NikAddressMismatch);
            }
            Some(matches)
        }
    };

    NikCrossCheck {
        dob_matches,
        gender_matches,
        address_matches,
        reason_codes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;
    use time::format_description::well_known::Iso8601;

    struct SetRegions(HashSet<String>);

    impl RegionLookup for SetRegions {
        fn exists(&self, code: &str) -> bool {
            self.0.contains(code)
        }
    }

    #[derive(Deserialize)]
    struct NikVectors {
        test_regions: Vec<String>,
        parse_cases: Vec<ParseVector>,
        cross_check_cases: Vec<CrossCheckVector>,
    }

    #[derive(Deserialize)]
    struct ParseVector {
        name: String,
        nik: String,
        expected: ExpectedParse,
    }

    #[derive(Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum ExpectedParse {
        Ok {
            province: String,
            regency: String,
            district: String,
            day: u8,
            month: u8,
            yy: u8,
            is_female: bool,
            gender: Gender,
            serial: String,
        },
        Err {
            error: String,
            code: Option<String>,
        },
    }

    #[derive(Deserialize)]
    struct CrossCheckVector {
        name: String,
        nik: String,
        printed_dob: Option<String>,
        printed_gender: Option<Gender>,
        printed_province_code: Option<String>,
        printed_regency_code: Option<String>,
        expected_reasons: Vec<ReasonCode>,
    }

    fn load_vectors() -> NikVectors {
        let raw = include_str!("../../../tests/vectors/nik.json");
        serde_json::from_str(raw).unwrap()
    }

    #[test]
    fn vectors_file_has_at_least_40_cases_and_all_pass() {
        let vectors = load_vectors();
        let total = vectors.parse_cases.len() + vectors.cross_check_cases.len();
        assert!(total >= 40, "expected >= 40 test vectors, got {total}");

        let regions = SetRegions(vectors.test_regions.into_iter().collect());

        for case in &vectors.parse_cases {
            let res = parse_nik(&case.nik, &regions);
            match &case.expected {
                ExpectedParse::Ok {
                    province,
                    regency,
                    district,
                    day,
                    month,
                    yy,
                    is_female,
                    gender,
                    serial,
                } => {
                    let info = res.unwrap_or_else(|e| {
                        panic!("case '{}' expected Ok, got Err({e:?})", case.name)
                    });
                    assert_eq!(&info.province, province, "case '{}'", case.name);
                    assert_eq!(&info.regency, regency, "case '{}'", case.name);
                    assert_eq!(&info.district, district, "case '{}'", case.name);
                    assert_eq!(info.day, *day, "case '{}'", case.name);
                    assert_eq!(info.month, *month, "case '{}'", case.name);
                    assert_eq!(info.yy, *yy, "case '{}'", case.name);
                    assert_eq!(info.is_female, *is_female, "case '{}'", case.name);
                    assert_eq!(info.gender, *gender, "case '{}'", case.name);
                    assert_eq!(&info.serial, serial, "case '{}'", case.name);
                }
                ExpectedParse::Err { error, code } => {
                    let err = res.unwrap_err();
                    match error.as_str() {
                        "format" => assert_eq!(err, NikError::Format, "case '{}'", case.name),
                        "birth_date" => {
                            assert_eq!(err, NikError::BirthDate, "case '{}'", case.name)
                        }
                        "serial" => assert_eq!(err, NikError::Serial, "case '{}'", case.name),
                        "region" => {
                            let expected_code = code.clone().unwrap();
                            assert_eq!(
                                err,
                                NikError::Region(expected_code),
                                "case '{}'",
                                case.name
                            );
                        }
                        other => panic!("unknown expected error '{other}' in case '{}'", case.name),
                    }
                }
            }
        }

        for case in &vectors.cross_check_cases {
            let info = parse_nik(&case.nik, &regions)
                .unwrap_or_else(|e| panic!("case '{}' failed parse: {e:?}", case.name));
            let dob = case
                .printed_dob
                .as_deref()
                .map(|s| Date::parse(s, &Iso8601::DATE).unwrap());
            let check = cross_check(
                &info,
                dob,
                case.printed_gender,
                case.printed_province_code.as_deref(),
                case.printed_regency_code.as_deref(),
            );
            assert_eq!(
                check.reason_codes, case.expected_reasons,
                "case '{}'",
                case.name
            );
            assert_eq!(
                check.is_consistent(),
                case.expected_reasons.is_empty(),
                "case '{}'",
                case.name
            );
        }
    }

    #[test]
    fn birth_date_in_century_resolves_valid_dates() {
        let regions = SetRegions(HashSet::from([
            "31".to_owned(),
            "3171".to_owned(),
            "317101".to_owned(),
        ]));
        let info = parse_nik("3171012902000001", &regions).unwrap();
        assert!(info.birth_date_in_century(1900).is_none());
        let d2000 = info.birth_date_in_century(2000).unwrap();
        assert_eq!(d2000.year(), 2000);
        assert_eq!(u8::from(d2000.month()), 2);
        assert_eq!(d2000.day(), 29);
        assert_eq!(Gender::Male.as_ktp_str(), "LAKI-LAKI");
        assert_eq!(Gender::Female.as_ktp_str(), "PEREMPUAN");
    }

    proptest! {
        #[test]
        fn proptest_valid_generated_nik_always_parses_and_cross_checks(
            year in 1920_i32..=2025_i32,
            month_num in 1_u8..=12_u8,
            day_offset in 0_u8..=30_u8,
            is_female in any::<bool>(),
            serial_num in 1_u16..=9999_u16,
            district_idx in 0_usize..=2_usize,
        ) {
            let districts = ["317101", "327301", "910101"];
            let district = districts[district_idx];
            let prov = &district[0..2];
            let reg = &district[0..4];
            let regions = SetRegions(HashSet::from([
                prov.to_owned(),
                reg.to_owned(),
                district.to_owned(),
            ]));

            let month = Month::try_from(month_num).unwrap();
            let max_day = month.length(year);
            let day = (day_offset % max_day) + 1;
            let dob = Date::from_calendar_date(year, month, day).unwrap();

            let dd = if is_female { day + 40 } else { day };
            let yy = (year % 100) as u8;
            let nik = format!("{district}{dd:02}{month_num:02}{yy:02}{serial_num:04}");

            let info = parse_nik(&nik, &regions).unwrap();
            prop_assert_eq!(&info.province, prov);
            prop_assert_eq!(&info.regency, reg);
            prop_assert_eq!(&info.district, district);
            prop_assert_eq!(info.day, day);
            prop_assert_eq!(info.month, month_num);
            prop_assert_eq!(info.yy, yy);
            prop_assert_eq!(info.is_female, is_female);

            let expected_gender = if is_female { Gender::Female } else { Gender::Male };
            let check = cross_check(&info, Some(dob), Some(expected_gender), Some(prov), Some(reg));
            prop_assert!(check.is_consistent());
            prop_assert_eq!(check.dob_matches, Some(true));
            prop_assert_eq!(check.gender_matches, Some(true));
            prop_assert_eq!(check.address_matches, Some(true));
        }
    }
}
