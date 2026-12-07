
## google-groups-001 (security & compliance groups)

### Test Overview

- **Test Description:** Dedicated security & compliance group emails exist, and have at least the configured minimum number of members.
- **Risk Level:** High
- **Risk Scenario:** Required security and compliance groups are missing, have insufficient membership, or do not permit public posting. As a result, security notifications, compliance communications, or other important information may not reach the appropriate individuals, potentially delaying incident response and preventing effective security oversight.

### Test Procedures

1. Obtain a list of Google Groups by calling the [groups.list](https://developers.google.com/workspace/admin/directory/reference/rest/v1/groups/list) method.
2. Save the list of Google Groups: admin/groups.json.
3. Perform the following for each Google Group:
   - Obtain the group members by calling the [members.list](https://developers.google.com/workspace/admin/directory/reference/rest/v1/members/list) method.
   - Save the group members: admin/groups/group_id/members.json.
   - Obtain the group settings by calling the [Groups Settings API](https://developers.google.com/workspace/admin/groups-settings/manage).
   - Save the group settings: admin/groups/group_id/settings.json.
4. For each required Google Group, perform the following:
   - Verify that a Google Group exists with an email address matching one of the configured required group emails. Group aliases are also considered.
   - Inspect the group membership to determine whether the group has at least the configured minimum number of members.
   - Inspect the `whoCanPostMessage` property in the group settings to determine whether it is set to `ANYONE_CAN_POST`.
5. For each required Google Group, determine whether all configuration requirements are satisfied.
   - **Passing:** The Google Group exists, has at least the configured minimum number of members, and has `whoCanPostMessage` set to `ANYONE_CAN_POST`.
   - **Failing:** The Google Group does not exist, has insufficient membership, or does not permit public posting.

### Test Attributes

- **Required Group Emails:** The following email addresses must be associated with Google Groups: configured required group emails.
- **Minimum Group Membership:** Each required Google Group must have at least the configured minimum number of members.
- **Public Posting:** Each required Google Group must have `whoCanPostMessage` set to `ANYONE_CAN_POST`.
- **Group Aliases:** Group primary email addresses, aliases, and non-editable aliases are considered when determining whether a required Google Group exists.
- **Optional Configuration:** If no required group emails are configured, no testing is performed.

### Remediation Guidance

For each required Google Group that does not meet the configuration requirements:

1. Open the [Google Groups Admin Console](https://admin.google.com/ac/groups).
2. Locate the required Google Group or create it if it does not exist.
3. Verify that the group's primary email address or an associated alias matches the required email address.
4. Navigate to the group's membership settings.
5. Add the appropriate individuals until the group meets the minimum membership requirement.
6. Navigate to the group's access settings.
7. Locate the **Who can post** setting and configure it to allow **Anyone on the web** to post.
8. Save the changes and verify that the group meets all configuration requirements.
