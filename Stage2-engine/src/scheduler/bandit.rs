use rand::rngs::StdRng;
use rand::SeedableRng;
use rand_distr::{Distribution, Gamma};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutatorArm {
    HavocPure = 0,
    HavocDict = 1,
    SpliceTokens = 2,
    LengthTlv = 3,
}

impl MutatorArm {
    pub const ALL: [MutatorArm; 4] = [
        MutatorArm::HavocPure,
        MutatorArm::HavocDict,
        MutatorArm::SpliceTokens,
        MutatorArm::LengthTlv,
    ];

    pub fn name(self) -> &'static str {
        match self {
            MutatorArm::HavocPure => "havoc",
            MutatorArm::HavocDict => "dict",
            MutatorArm::SpliceTokens => "splice",
            MutatorArm::LengthTlv => "tlv",
        }
    }

    #[inline]
    pub fn is_unstructured(self) -> bool {
        matches!(self, MutatorArm::HavocPure)
    }
}

#[derive(Debug, Clone)]
struct ArmState {
    alpha: f64,
    beta: f64,
    weight: f64,
}

pub struct DiscountedGammaPoissonBandit {
    gamma: f64,
    min_arm_floor: f64,
    min_unstructured_floor: f64,
    arms: [ArmState; 4],
    rng: StdRng,
}

impl DiscountedGammaPoissonBandit {
    pub fn new(gamma: f64, seed: u64) -> Self {
        let gamma = gamma.clamp(0.85, 0.95);
        let init = ArmState {
            alpha: 1.0,
            beta: 1.0,
            weight: 0.25,
        };
        let mut bandit = Self {
            gamma,
            min_arm_floor: 0.10,
            min_unstructured_floor: 0.50,
            arms: [init.clone(), init.clone(), init.clone(), init],
            rng: StdRng::seed_from_u64(seed),
        };
        bandit.recompute_weights();
        bandit
    }

    pub fn update_epoch(&mut self, new_edges: [u64; 4], core_seconds: [f64; 4]) {
        for i in 0..4 {
            self.arms[i].alpha = (self.gamma * self.arms[i].alpha + new_edges[i] as f64).max(1e-3);
            self.arms[i].beta = (self.gamma * self.arms[i].beta + core_seconds[i]).max(1e-3);
        }
        self.recompute_weights();
    }

    pub fn recompute_weights(&mut self) {
        let mut samples = [0.0_f64; 4];
        let mut sum = 0.0_f64;
        for (i, arm) in self.arms.iter().enumerate() {
            let dist = Gamma::new(arm.alpha, 1.0 / arm.beta).unwrap();
            let s = dist.sample(&mut self.rng).max(1e-6);
            samples[i] = s;
            sum += s;
        }

        let floor = self.min_arm_floor;
        let rem = 1.0 - floor * 4.0;
        let mut w = [0.0_f64; 4];
        for i in 0..4 {
            w[i] = floor + rem * (samples[i] / sum);
        }

        if w[0] < self.min_unstructured_floor {
            let deficit = self.min_unstructured_floor - w[0];
            w[0] = self.min_unstructured_floor;
            let other_excess: f64 = w[1..].iter().map(|&x| (x - floor).max(0.0)).sum();
            if other_excess > 1e-9 {
                for slot in &mut w[1..] {
                    let take = deficit * ((*slot - floor).max(0.0) / other_excess);
                    *slot = (*slot - take).max(floor);
                }
            }
        }

        for i in 0..4 {
            self.arms[i].weight = w[i];
        }
    }

    pub fn select_arm(&mut self) -> MutatorArm {
        use rand::Rng;
        let mut r: f64 = self.rng.gen();
        for (i, arm) in self.arms.iter().enumerate() {
            if r <= arm.weight {
                return MutatorArm::ALL[i];
            }
            r -= arm.weight;
        }
        MutatorArm::HavocPure
    }

    pub fn weights_map(&self) -> BTreeMap<String, f64> {
        MutatorArm::ALL
            .iter()
            .enumerate()
            .map(|(i, arm)| {
                let rounded = (self.arms[i].weight * 1000.0).round() / 1000.0;
                (arm.name().to_string(), rounded)
            })
            .collect()
    }
}
