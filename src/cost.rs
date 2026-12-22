// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Cost of the requests, in integers.
use crate::streaming::Tally;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use std::fmt;

const NANOS: f64 = 1e9;

/// Amount of money in billionths of the currency, so that the cost of a single
/// token is not rounded. The largest one is 18 billion.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Amount(pub u64);

impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let nanos = (f64::deserialize(deserializer)? * NANOS).round();
        // False for NaN
        if (0.0..u64::MAX as f64).contains(&nanos) {
            Ok(Self(nanos as u64))
        } else {
            Err(D::Error::custom("invalid amount of money"))
        }
    }
}

impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.0 as f64 / NANOS)
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0 as f64 / NANOS)
    }
}

/// Prices of a million tokens
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Prices {
    pub input: Amount,
    pub output: Amount,
    /// Input tokens read from a cache, same as `input` by default.
    pub cached_input: Option<Amount>,
}

impl Prices {
    /// Rounded up to a billionth.
    pub fn cost(&self, tally: &Tally) -> Amount {
        let cost = |tokens: u64, price: Amount| u128::from(tokens) * u128::from(price.0);
        let cached = tally.cached.min(tally.input);
        let total = cost(tally.input - cached, self.input)
            + cost(cached, self.cached_input.unwrap_or(self.input))
            + cost(tally.output, self.output);
        Amount(u64::try_from(total.div_ceil(1_000_000)).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prices(yaml: &str) -> Prices {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn costs_are_exact() {
        let tally = Tally { input: 1_000, output: 10, cached: 400, estimated: false };
        let cost = |yaml: &str| prices(yaml).cost(&tally);
        assert_eq!(cost("{input: 3, output: 15}"), Amount(3_150_000));
        assert_eq!(cost("{input: 3, output: 15, cached_input: 0.3}"), Amount(2_070_000));
        assert_eq!(cost("{input: 0, output: 0}"), Amount(0));
        // A single token of a cheap model still costs something.
        let one = Tally { input: 1, ..Default::default() };
        assert_eq!(prices("{input: 0.075, output: 0.3}").cost(&one), Amount(75));
        assert_eq!(prices("{input: 0.0001, output: 0}").cost(&one), Amount(1));
        let huge = Tally { input: u64::MAX, output: u64::MAX, ..Default::default() };
        assert_eq!(prices("{input: 1000000, output: 1}").cost(&huge), Amount(u64::MAX));
    }

    #[test]
    fn amounts_are_read_and_written() {
        for yaml in ["-1", ".nan", ".inf", "1e30", "'1'"] {
            assert!(serde_yaml::from_str::<Amount>(yaml).is_err(), "{yaml}");
        }
        for (yaml, nanos) in [("0.1", 100_000_000), ("50", 50_000_000_000), ("0.000000001", 1)] {
            let amount: Amount = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(amount, Amount(nanos));
        }
        assert_eq!(Amount(2_070_000).to_string(), "0.00207");
        assert_eq!(serde_json::to_string(&Amount(2_070_000)).unwrap(), "0.00207");
    }
}
