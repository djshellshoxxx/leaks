// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device custody flag (ADR-043, 12 §4.2, 04 §9.4 `device_custody`).
//!
//! The value comes from the member's verified Key Directory entry, never from the keystore
//! file. It is an indicator: whoever administers the computer can defeat it.

/// Recorded custody of this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceCustody {
    /// Recorded as not enrolled in the organisation's device management.
    IndependentAttested,
    /// Managed by the operating organisation.
    OrganisationManaged,
    /// Nothing verified is known. The default.
    #[default]
    Unknown,
}

/// Whether the organisation itself may be the adversary of a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelClass {
    /// Channel of type INDEPENDENT (IG, audit committee, ombudsman, external counsel, ethics).
    Independent,
    /// Any other channel.
    Standard,
}

/// Whether an active DANGEROUS custody exception exists for the channel (15 DC-16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyException {
    /// No exception.
    None,
    /// An approved exception is active.
    Active,
}

/// Outcome of the custody rule for receiving reports on a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum IntakeDecision {
    /// Allowed.
    Allowed,
    /// Allowed only by the exception: the banner stays and cannot be dismissed.
    AllowedWithBanner,
    /// Refused.
    Blocked,
}

impl DeviceCustody {
    /// Status-bar text (12 §4.2).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::IndependentAttested => "Custody: independent (attested)",
            Self::OrganisationManaged => "Custody: organisation-managed",
            Self::Unknown => "Custody: unknown",
        }
    }

    /// The custody rule of 12 §4.2.
    pub fn intake(self, channel: ChannelClass, exception: CustodyException) -> IntakeDecision {
        match (channel, self, exception) {
            (ChannelClass::Standard, _, _) | (_, Self::IndependentAttested, _) => {
                IntakeDecision::Allowed
            }
            (_, _, CustodyException::Active) => IntakeDecision::AllowedWithBanner,
            (_, _, CustodyException::None) => IntakeDecision::Blocked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_channels_need_attested_custody_or_an_exception() {
        use CustodyException as E;
        use IntakeDecision as D;
        let ind = ChannelClass::Independent;
        assert_eq!(DeviceCustody::default(), DeviceCustody::Unknown);
        assert_eq!(
            DeviceCustody::IndependentAttested.intake(ind, E::None),
            D::Allowed
        );
        for c in [DeviceCustody::OrganisationManaged, DeviceCustody::Unknown] {
            assert_eq!(c.intake(ind, E::None), D::Blocked);
            assert_eq!(c.intake(ind, E::Active), D::AllowedWithBanner);
            assert_eq!(c.intake(ChannelClass::Standard, E::None), D::Allowed);
        }
    }
}
