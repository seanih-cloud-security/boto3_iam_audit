import boto3
import json
from datetime import datetime
from botocore.exceptions import ClientError

iam_client = boto3.client("iam")


def combine_policy_documents(new_list: list, *policy_doc_lists: list):
    for doc_list in policy_doc_lists:
        new_list.extend(doc_list)


print("Starting IAM audit...\n")


# * ---<<<< USERS SECTION >>>>---
try:
    all_users_details = iam_client.list_users()["Users"]
    usernames = []

    for user in all_users_details:
        usernames.append(user["UserName"])

    # * check for attached/inline user policies
    users_with_managed_policies = []
    users_with_inline_policies = []

    if usernames:
        for user in usernames:
            users_with_managed_policies.append(
                {
                    "UserName": user,
                    "AttachedUserPolicies": iam_client.list_attached_user_policies(
                        UserName=user
                    )["AttachedPolicies"],
                }
            )

            users_with_inline_policies.append(
                {
                    "UserName": user,
                    "InlineUserPolicies": iam_client.list_user_policies(UserName=user)[
                        "PolicyNames"
                    ],
                }
            )
    else:
        print("No users found")

    # * get managed user policy docs
    managed_user_policy_docs = []

    if users_with_managed_policies:
        for obj in users_with_managed_policies:
            user_name = obj["UserName"]
            policy_list = obj["AttachedUserPolicies"]

            if policy_list:
                for policy in obj["AttachedUserPolicies"]:
                    arn = policy["PolicyArn"]

                    policy_meta = iam_client.get_policy(PolicyArn=arn)["Policy"]

                    version_id = policy_meta["DefaultVersionId"]

                    policy_name = policy_meta["PolicyName"]

                    doc = iam_client.get_policy_version(
                        PolicyArn=arn, VersionId=version_id
                    )["PolicyVersion"]["Document"]

                    managed_user_policy_docs.append(
                        {
                            "EntityType": "user",
                            "EntityName": user_name,
                            "PolicyType": "managed",
                            "PolicyName": policy_name,
                            "PolicyArn": arn,
                            "PolicyDocument": doc,
                        }
                    )

    # * get inline user policy docs
    inline_user_policy_docs = []

    if users_with_inline_policies:
        for obj in users_with_inline_policies:
            username = obj["UserName"]
            policy_list = obj["InlineUserPolicies"]

            if policy_list:
                for policy in policy_list:
                    inline_user_policy_docs.append(
                        {
                            "EntityType": "user",
                            "EntityName": username,
                            "PolicyType": "inline",
                            "PolicyName": policy,
                            "PolicyDocument": iam_client.get_user_policy(
                                UserName=username, PolicyName=policy
                            )["PolicyDocument"],
                        }
                    )
except Exception as e:
    print(f"An error occured in the 'users' section:\n{e}")


# * ---<<<< GROUPS SECTION >>>>---
try:
    all_groups_details = iam_client.list_groups()["Groups"]
    group_names = []

    for group in all_groups_details:
        group_names.append(group["GroupName"])

    # * check for attached/inline group policies
    groups_with_managed_policies = []
    groups_with_inline_policies = []

    if group_names:
        for g_name in group_names:
            groups_with_managed_policies.append(
                {
                    "GroupName": g_name,
                    "AttachedGroupPolicies": iam_client.list_attached_group_policies(
                        GroupName=g_name
                    )["AttachedPolicies"],
                }
            )

            groups_with_inline_policies.append(
                {
                    "GroupName": g_name,
                    "InlineGroupPolicies": iam_client.list_group_policies(
                        GroupName=g_name
                    )["PolicyNames"],
                }
            )
    else:
        print("No groups found")

    # * get managed group policy docs
    managed_group_policy_docs = []

    if groups_with_managed_policies:
        for obj in groups_with_managed_policies:
            group_name = obj["GroupName"]
            policy_list = obj["AttachedGroupPolicies"]

            if policy_list:
                for policy in policy_list:
                    arn = policy["PolicyArn"]

                    policy_meta = iam_client.get_policy(PolicyArn=arn)["Policy"]

                    version_id = policy_meta["DefaultVersionId"]

                    policy_name = policy_meta["PolicyName"]

                    doc = iam_client.get_policy_version(
                        PolicyArn=arn, VersionId=version_id
                    )["PolicyVersion"]["Document"]

                    managed_group_policy_docs.append(
                        {
                            "EntityType": "group",
                            "EntityName": group_name,
                            "PolicyType": "managed",
                            "PolicyName": policy_name,
                            "PolicyArn": arn,
                            "PolicyDocument": doc,
                        }
                    )

    # * get inline group policy docs
    inline_group_policy_docs = []

    if groups_with_inline_policies:
        for obj in groups_with_inline_policies:
            groupname = obj["GroupName"]
            policy_list = obj["InlineGroupPolicies"]

            if policy_list:
                for policy in policy_list:
                    inline_group_policy_docs.append(
                        {
                            "EntityType": "group",
                            "EntityName": groupname,
                            "PolicyType": "inline",
                            "PolicyName": policy,
                            "PolicyDocument": iam_client.get_group_policy(
                                GroupName=groupname, PolicyName=policy
                            )["PolicyDocument"],
                        }
                    )
except Exception as e:
    print(f"An error occured in the 'groups' section:\n{e}")


# * ---<<<< ROLES SECTION >>>>---
try:
    all_roles_details = iam_client.list_roles()["Roles"]
    role_names = []

    for role in all_roles_details:
        role_names.append(role["RoleName"])

    # * check for attached/inline role policies
    roles_with_managed_policies = []
    roles_with_inline_policies = []

    if role_names:
        for r_name in role_names:
            roles_with_managed_policies.append(
                {
                    "RoleName": r_name,
                    "AttachedRolePolicies": iam_client.list_attached_role_policies(
                        RoleName=r_name
                    )["AttachedPolicies"],
                }
            )

            roles_with_inline_policies.append(
                {
                    "RoleName": r_name,
                    "InlineRolePolicies": iam_client.list_role_policies(
                        RoleName=r_name
                    )["PolicyNames"],
                }
            )
    else:
        print("No roles found")

    # * get managed role policy docs
    managed_role_policy_docs = []

    if roles_with_managed_policies:
        for obj in roles_with_managed_policies:
            role_name = obj["RoleName"]
            policy_list = obj["AttachedRolePolicies"]

            if policy_list:
                for policy in policy_list:
                    arn = policy["PolicyArn"]

                    policy_meta = iam_client.get_policy(PolicyArn=arn)["Policy"]

                    version_id = policy_meta["DefaultVersionId"]

                    policy_name = policy_meta["PolicyName"]

                    doc = iam_client.get_policy_version(
                        PolicyArn=arn, VersionId=version_id
                    )["PolicyVersion"]["Document"]

                    # filter out AWS managed roles
                    if not role_name.startswith("AWS"):
                        managed_role_policy_docs.append(
                            {
                                "EntityType": "role",
                                "EntityName": role_name,
                                "PolicyType": "managed",
                                "PolicyName": policy_name,
                                "PolicyArn": arn,
                                "PolicyDocument": doc,
                            }
                        )

    # * get inline role policy docs
    inline_role_policy_docs = []

    if roles_with_inline_policies:
        for obj in roles_with_inline_policies:
            role_name = obj["RoleName"]
            policy_list = obj["InlineRolePolicies"]

            if policy_list:
                for policy in policy_list:
                    inline_role_policy_docs.append(
                        {
                            "EntityType": "role",
                            "EntityName": role_name,
                            "PolicyType": "inline",
                            "PolicyName": policy,
                            "PolicyDocument": iam_client.get_role_policy(
                                RoleName=role_name, PolicyName=policy
                            )["PolicyDocument"],
                        }
                    )
except Exception as e:
    print(f"An error occured in the 'roles' section:\n{e}")


# * ---<<<< COMBINE ALL POLICY DOCUMENT LISTS >>>>---
all_combined_documents_list = []

# deconstruct and combine list items
combined_list_items = [
    *managed_user_policy_docs,
    *inline_user_policy_docs,
    *managed_group_policy_docs,
    *inline_group_policy_docs,
    *managed_role_policy_docs,
    *inline_role_policy_docs,
]

combine_policy_documents(all_combined_documents_list, combined_list_items)

# serialize all documents as JSON
combined_json_string = json.dumps(all_combined_documents_list)


# * ---<<<< BEDROCK INTEGRATION >>>>---
bedrock_client = boto3.client("bedrock-runtime")
model_id = "us.anthropic.claude-3-5-haiku-20241022-v1:0"

# Define the structural requirements
system_prompt = """
You are an AWS IAM security expert. 
<instructions>
Analyze the collection of IAM entities and their related policies, then rate them based on security risk level (e.g., "*" giving broad permissions to resources and actions, IAM write permissions, etc).
</instructions>

<scoring_rubric>
NONE - No risk.
LOW - Minor risk, easily mitigated.
MEDIUM - Potential to compromise business resources.
HIGH - Likely to be targeted for exploitation.
CRITICAL - Immediate risk of compromise to core business resources.
</scoring_rubric>

<output_rules>
- Provide a 1-sentence justification for each score.
- Separate each finding based on grouped entity information, with strict adherence to the template below:
    *** # N ***
    EntityType: user
    EntityName: my_username
    PolicyType: inline
    PolicyName: NewInlinePolicy
    Risk: NONE
    Reason: ReadOnly policy for public items in S3
- Conclude with key observations and recommended immediate actions.
</output_rules>
"""

prompt = combined_json_string

native_request = {
    "anthropic_version": "bedrock-2023-05-31",
    "max_tokens": 4096,
    "temperature": 0.5,
    "system": system_prompt,
    "messages": [
        {
            "role": "user",
            "content": [{"type": "text", "text": prompt}],
        }
    ],
}

request = json.dumps(native_request)
audit_results = ""

try:
    response = bedrock_client.invoke_model(modelId=model_id, body=request)
    # Parse the response stream
    response_body = json.loads(response.get("body").read())
    audit_results = response_body["content"][0]["text"]
except (ClientError, Exception) as e:
    print(f"ERROR: Can't invoke '{model_id}'.\nReason: {e}")
    exit(1)


# * ---<<<< WRITE AUDIT TO FILE >>>>---
now = datetime.now()

formatted_date = now.strftime("%m-%d-%Y")

with open(f"{formatted_date}_IAM_audit.txt", "w") as f:
    f.write(audit_results)

print(f"The {formatted_date} IAM audit was successfully completed!")
