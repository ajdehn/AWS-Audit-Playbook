
## google-auth-001 (Google user MFA)

### Test Overview

- **Test Description:** Google users with an active console password have MFA enabled.
- **Risk Level:** High
- **Risk Scenario:** A Google user's credentials are compromised through phishing or password reuse. Because 2-Step Verification is not enabled, the attacker is able to authenticate directly into the Google Workspace account and gain access to sensitive information, resulting in unauthorized data exposure and potential account compromise.

### Test Procedures

1. Obtain a list of Google users by calling the [users.list](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/list) method.
2. Save the list of Google users: [admin/users.json](../../../evidence_library/google/audit_evidence/admin/users.json).
3. For each Google user, perform the following:
   - If the user is suspended, no further testing is required.
   - Inspect the `creationTime` property to determine whether the user was created within the configured MFA grace period.
   - If the user was created within the MFA grace period, no further testing is required.
   - For users outside the MFA grace period, inspect the `isEnrolledIn2Sv` property to determine whether it is set to `true`.
4. For each applicable Google user, determine whether 2-Step Verification is enabled.
   - **Passing:** The `isEnrolledIn2Sv` property is set to `true`.
   - **Failing:** The `isEnrolledIn2Sv` property is set to `false` or is not present.

### Test Attributes

- **MFA Grace Period:** Google users must be at least the configured number of days old before MFA enrollment is required. Refer to the `creationTime` property in `admin/users.json`.
- **Suspended Users:** Suspended Google users are excluded from MFA testing.
- **New Users:** Users created within the configured MFA grace period are excluded from MFA testing.

### Remediation Guidance

Send the instructions below to each individual responsible for a Google user without 2-Step Verification:

1. Open the [Google Account Security page](https://myaccount.google.com/security).
2. Navigate to **How you sign in to Google**.
3. Select **2-Step Verification**.
4. Follow the instructions to enable 2-Step Verification.
5. Complete the registration process using an approved authentication method.
6. Verify that 2-Step Verification is successfully enabled.
