use std::net::IpAddr;
use std::path::Path;

use anyhow::Result;
use serde::Deserialize;

use crate::GeoInfo;

pub struct GeoIpResolver {
    city_reader: Option<maxminddb::Reader<Vec<u8>>>,
    asn_reader: Option<maxminddb::Reader<Vec<u8>>>,
}

#[derive(Deserialize)]
struct GeoCity<'a> {
    #[serde(borrow)]
    country: Option<GeoCountry<'a>>,
    #[serde(borrow)]
    city: Option<GeoCityName<'a>>,
    location: Option<GeoLocation>,
}

#[derive(Deserialize)]
struct GeoCountry<'a> {
    #[serde(borrow)]
    iso_code: Option<&'a str>,
    #[serde(borrow)]
    names: Option<std::collections::HashMap<&'a str, &'a str>>,
}

#[derive(Deserialize)]
struct GeoCityName<'a> {
    #[serde(borrow)]
    names: Option<std::collections::HashMap<&'a str, &'a str>>,
}

#[derive(Deserialize)]
struct GeoLocation {
    latitude: Option<f64>,
    longitude: Option<f64>,
}

#[derive(Deserialize)]
struct AsnRecord<'a> {
    autonomous_system_number: Option<u32>,
    #[serde(borrow)]
    autonomous_system_organization: Option<&'a str>,
}

impl GeoIpResolver {
    pub fn new(city_db: Option<&Path>, asn_db: Option<&Path>) -> Result<Self> {
        let city_reader = match city_db {
            Some(p) => Some(maxminddb::Reader::open_readfile(p)?),
            None => None,
        };
        let asn_reader = match asn_db {
            Some(p) => Some(maxminddb::Reader::open_readfile(p)?),
            None => None,
        };
        Ok(Self {
            city_reader,
            asn_reader,
        })
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<GeoInfo> {
        let city_result: Option<GeoCity<'_>> =
            self.city_reader.as_ref().and_then(|r| r.lookup(ip).ok());

        let asn_result: Option<AsnRecord<'_>> =
            self.asn_reader.as_ref().and_then(|r| r.lookup(ip).ok());

        if city_result.is_none() && asn_result.is_none() {
            return None;
        }

        let mut info = GeoInfo {
            country: None,
            country_code: None,
            city: None,
            asn: None,
            as_org: None,
            latitude: None,
            longitude: None,
        };

        if let Some(city) = &city_result {
            if let Some(ref country) = city.country {
                info.country_code = country.iso_code.map(String::from);
                info.country = country
                    .names
                    .as_ref()
                    .and_then(|n| n.get("en").copied())
                    .map(String::from);
            }
            if let Some(ref c) = city.city {
                info.city = c
                    .names
                    .as_ref()
                    .and_then(|n| n.get("en").copied())
                    .map(String::from);
            }
            if let Some(ref loc) = city.location {
                info.latitude = loc.latitude;
                info.longitude = loc.longitude;
            }
        }

        if let Some(asn) = &asn_result {
            info.asn = asn.autonomous_system_number;
            info.as_org = asn.autonomous_system_organization.map(String::from);
        }

        Some(info)
    }
}
