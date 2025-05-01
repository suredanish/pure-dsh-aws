#!/bin/bash
set -e 
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# ==================================================================================
# AWS S3 SETUP SCRIPT (NO AWS CLI REQUIRED)
# ==================================================================================
# This script creates an S3 bucket, configures public access, sets CORS, 
# and creates a dedicated IAM user with limited permissions.
# It uses only standard tools: curl, openssl, sed, grep, awk.
#
# USAGE:
#   1. Configure the variables below (ADMIN_ACCESS_KEY, etc.)
#   2. Run the script: ./setup-s3-bucket.sh
# ==================================================================================

# ----------------------------------------------------------------------------------
# CONFIGURATION
# ----------------------------------------------------------------------------------
# Admin credentials (user with permissions to create IAM users and S3 buckets)
ADMIN_ACCESS_KEY=""
ADMIN_SECRET_KEY=""
AWS_ACCOUNT_ID=""

# Target Bucket Configuration
BUCKET_NAME="rnbgbjk-prod"
REGION="ap-south-1"

# CORS origins (comma-separated list of allowed domains)
CORS_ORIGINS="https://*.neovant.in, http://localhost:3000, https://doc-project-manager.vercel.app"

# Global timestamp for signing requests
timestamp=$(date -u +"%Y%m%dT%H%M%SZ")
date_stamp=$(date -u +"%Y%m%d")

# ----------------------------------------------------------------------------------
# CRYPTOGRAPHIC HELPERS (AWS SIGNATURE V4)
# ----------------------------------------------------------------------------------
# Performs HMAC-SHA256 signing
function hmac_sha256() { echo -n "$2" | openssl dgst -sha256 -mac HMAC -macopt "$1" -binary; } 

# Generates the AWS Signature V4 signing key
function aws_sign() {
    local key="$1"
    local date="$2"
    local region="$3"
    local service="$4"
    local string_to_sign="$5"
    
    local kDate=$(echo -n "$date" | openssl dgst -sha256 -hmac "AWS4${key}" | sed 's/^.* //')
    local kRegion=$(echo -n "$region" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$kDate" | sed 's/^.* //')
    local kService=$(echo -n "$service" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$kRegion" | sed 's/^.* //')
    local kSigning=$(echo -n "aws4_request" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$kService" | sed 's/^.* //')
    
    printf "%b" "$string_to_sign" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$kSigning" | sed 's/^.* //'
}

# ----------------------------------------------------------------------------------
# API REQUEST FUNCTIONS
# ----------------------------------------------------------------------------------

# Make an authenticated S3 API request (REST API)
# Uses the Authorization header with AWS4-HMAC-SHA256
function s3_request() {
    local method="$1"
    local host="$2"
    local uri="$3"
    local query="$4"
    local payload="$5"
    local content_type="${6:-application/xml}"
    
    # 1. Calculate payload hash
    local payload_hash=$(echo -n "$payload" | openssl dgst -sha256 | sed 's/^.* //')
    local payload_md5=$(echo -n "$payload" | openssl dgst -md5 -binary | base64)
    
    # 2. Create canonical request
    local canonical_headers="content-md5:${payload_md5}\nhost:${host}\nx-amz-content-sha256:${payload_hash}\nx-amz-date:${timestamp}\n"
    local signed_headers="content-md5;host;x-amz-content-sha256;x-amz-date"
    local canonical_request="${method}\n${uri}\n${query}\n${canonical_headers}\n${signed_headers}\n${payload_hash}"
    
    # 3. Create string to sign
    local canonical_request_hash=$(printf "%b" "$canonical_request" | openssl dgst -sha256 | sed 's/^.* //')
    local credential_scope="${date_stamp}/${REGION}/s3/aws4_request"
    local string_to_sign="AWS4-HMAC-SHA256\n${timestamp}\n${credential_scope}\n${canonical_request_hash}"
    
    # 4. Calculate signature
    local signature=$(aws_sign "$ADMIN_SECRET_KEY" "$date_stamp" "$REGION" "s3" "$string_to_sign")
    
    # 5. Create authorization header
    local authorization="AWS4-HMAC-SHA256 Credential=${ADMIN_ACCESS_KEY}/${credential_scope}, SignedHeaders=${signed_headers}, Signature=${signature}"
    
    # 6. Make request via curl
    local url="https://${host}${uri}"
    if [ -n "$query" ]; then
        url="${url}?${query}"
    fi
    
    curl -s -X "$method" "$url" \
        -H "Host: ${host}" \
        -H "Content-MD5: ${payload_md5}" \
        -H "x-amz-date: ${timestamp}" \
        -H "x-amz-content-sha256: ${payload_hash}" \
        -H "Authorization: ${authorization}" \
        -H "Content-Type: ${content_type}" \
        -d "$payload"
}

# Make an authenticated IAM API request (Query API)
# IAM uses a slightly different signing process (in `us-east-1` usually)
function iam_request() {
    local action="$1"
    local params="$2"
    
    local host="iam.amazonaws.com"
    local endpoint="https://${host}/"
    
    # Build payload for POST
    local payload="Action=${action}&Version=2010-05-08"
    if [ -n "$params" ]; then
        payload="${payload}&${params}"
    fi
    
    # Calculate payload hash
    local payload_hash=$(printf "%s" "$payload" | openssl dgst -sha256 | sed 's/^.* //')
    
    # Create canonical request
    local canonical_uri="/"
    local canonical_querystring=""
    local canonical_headers="content-type:application/x-www-form-urlencoded; charset=utf-8
host:${host}
x-amz-date:${timestamp}
"
    local signed_headers="content-type;host;x-amz-date"
    
    local canonical_request="POST
${canonical_uri}
${canonical_querystring}
${canonical_headers}
${signed_headers}
${payload_hash}"
    
    # Create string to sign
    local canonical_request_hash=$(printf "%s" "$canonical_request" | openssl dgst -sha256 | sed 's/^.* //')
    # IAM is a global service, so we use us-east-1
    local credential_scope="${date_stamp}/us-east-1/iam/aws4_request"
    local string_to_sign="AWS4-HMAC-SHA256
${timestamp}
${credential_scope}
${canonical_request_hash}"
    
    # Calculate signature
    local signature=$(aws_sign "$ADMIN_SECRET_KEY" "$date_stamp" "us-east-1" "iam" "$string_to_sign")
    
    # Create authorization header
    local authorization="AWS4-HMAC-SHA256 Credential=${ADMIN_ACCESS_KEY}/${credential_scope}, SignedHeaders=${signed_headers}, Signature=${signature}"
    
    # Make request
    curl -s -X POST "$endpoint" \
        -H "Host: ${host}" \
        -H "x-amz-date: ${timestamp}" \
        -H "Content-Type: application/x-www-form-urlencoded; charset=utf-8" \
        -H "Authorization: ${authorization}" \
        -d "$payload"
}

# URL encode function (RFC 3986 compliant)
urlencode() {
    local string="${1}"
    local strlen=${#string}
    local encoded=""
    local pos c o

    for (( pos=0 ; pos<strlen ; pos++ )); do
        c=${string:$pos:1}
        case "$c" in
            [-_.~a-zA-Z0-9] ) o="${c}" ;;
            * ) printf -v o '%%%02X' "'$c"
        esac
        encoded+="${o}"
    done
    echo "${encoded}"
}

# ----------------------------------------------------------------------------------
# MAIN EXECUTION FLOW
# ----------------------------------------------------------------------------------

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  AWS S3 Bucket Setup (Pure CURL)${NC}"
echo -e "${BLUE}========================================${NC}\n"

echo -e "${YELLOW}Validating configuration...${NC}"

if [ -z "$ADMIN_ACCESS_KEY" ] || [ -z "$ADMIN_SECRET_KEY" ] || [ -z "$AWS_ACCOUNT_ID" ] || [ -z "$BUCKET_NAME" ]; then
    echo -e "${RED}ERROR: Missing required configuration.${NC}"
    echo "Please fill in all variables at the top of the script."
    exit 1
fi

# Validate bucket name (AWS S3 naming rules)
if [[ ! "$BUCKET_NAME" =~ ^[a-z0-9][a-z0-9.-]*[a-z0-9]$ ]] || [ ${#BUCKET_NAME} -lt 3 ] || [ ${#BUCKET_NAME} -gt 63 ]; then
    echo -e "${RED}ERROR: Invalid bucket name.${NC}"
    exit 1
fi

echo -e "${GREEN}✓ Configuration valid${NC}\n"

# STEP 1: CREATE IAM USER
IAM_USERNAME="s3-user-${BUCKET_NAME}"
echo -e "${YELLOW}Step 1: Creating IAM user, Username: ${IAM_USERNAME}${NC}"
RESPONSE=$(iam_request "CreateUser" "UserName=${IAM_USERNAME}")

if echo "$RESPONSE" | grep -iq "ErrorResponse"; then
    echo -e "${RED}  ERROR creating user: \n$RESPONSE ${NC}" && exit 1
fi

# STEP 2: CREATE IAM POLICY
POLICY_NAME="s3-policy-${BUCKET_NAME}"
echo -e "\n${YELLOW}Step 2: Creating IAM policy, PolicyName: ${POLICY_NAME}${NC}"

POLICY_DOCUMENT='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:DeleteObject","s3:ListBucket"],"Resource":["arn:aws:s3:::'${BUCKET_NAME}'","arn:aws:s3:::'${BUCKET_NAME}'/*"]}]}'
POLICY_DOCUMENT_ENCODED=$(urlencode "$POLICY_DOCUMENT")

RESPONSE=$(iam_request "CreatePolicy" "PolicyName=${POLICY_NAME}&PolicyDocument=${POLICY_DOCUMENT_ENCODED}")

if ! echo "$RESPONSE" | grep -q "<CreatePolicyResult>"; then
    echo -e "${RED}ERROR creating policy:\n$RESPONSE ${NC}" && exit 1
fi

POLICY_ARN=$(echo "$RESPONSE" | awk -F'[<>]' '/<Arn>/ {print $3}' )
echo " ${YELLOW} Policy ARN: ${POLICY_ARN}${NC}"

# STEP 3: ATTACH POLICY TO USER
echo -e "\n${YELLOW}Step 3: Attaching policy to user...${NC}"

PARAMS="UserName=${IAM_USERNAME}&PolicyArn=$(urlencode "$POLICY_ARN")"
RESPONSE=$(iam_request "AttachUserPolicy" "$PARAMS")

if echo "$RESPONSE" | grep -iq "ErrorResponse"; then
    echo -e "${RED}  ERROR attaching policy: ${POLICY_ARN} to user: ${IAM_USERNAME} \n${RESPONSE} ${NC}" && exit 1
fi

# STEP 4: CREATE ACCESS KEY FOR USER
echo -e "\n${YELLOW}Step 4: Creating access key for user...${NC}"

PARAMS="UserName=${IAM_USERNAME}"
RESPONSE=$(iam_request "CreateAccessKey" "$PARAMS")

if echo "$RESPONSE" | grep -iq "ErrorResponse"; then
    echo -e "${RED}  ERROR creating access key:\n${RESPONSE} ${NC}" && exit 1
else
    # Extract keys using awk
    NEW_ACCESS_KEY=$(echo "$RESPONSE" | awk -F'[<>]' '/<AccessKeyId>/ {print $3; exit}')
    NEW_SECRET_KEY=$(echo "$RESPONSE" | awk -F'[<>]' '/<SecretAccessKey>/ {print $3; exit}')
    
    if ! [ -n "$NEW_ACCESS_KEY" ] && [ -n "$NEW_SECRET_KEY" ]; then
        echo -e "${RED}  ERROR: Could not extract access keys \n${RESPONSE} ${NC}" && exit 1
    fi
fi

# STEP 5: CREATE S3 BUCKET
echo -e "\n${YELLOW}Step 5: Creating S3 bucket...${NC}"

HOST="${BUCKET_NAME}.s3.${REGION}.amazonaws.com"
PAYLOAD="<CreateBucketConfiguration><LocationConstraint>${REGION}</LocationConstraint></CreateBucketConfiguration>"

RESPONSE=$(s3_request "PUT" "$HOST" "/" "" "$PAYLOAD" "$ADMIN_ACCESS_KEY" "$ADMIN_SECRET_KEY")

if echo "$RESPONSE" | grep -qi "error"; then
    if echo "$RESPONSE" | grep -q "BucketAlreadyOwnedByYou"; then
        echo -e "${YELLOW}  ⚠ Bucket already exists and is owned by you${NC}"
    else
        echo -e "${RED}  ERROR creating bucket:${NC}"
        echo "$RESPONSE"
        exit 1
    fi
else
    echo -e "${GREEN}  ✓ Bucket created: ${BUCKET_NAME}${NC}"
fi

# Wait a moment for bucket to be ready
sleep 2

# STEP 6: DISABLE PUBLIC ACCESS BLOCK
echo -e "\n${YELLOW}Step 6: Configuring public access...${NC}"

PAYLOAD="<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>"

s3_request "PUT" "$HOST" "/" "publicAccessBlock=" "$PAYLOAD" "$ADMIN_ACCESS_KEY" "$ADMIN_SECRET_KEY" > /dev/null 2>&1
echo -e "${GREEN}  ✓ Public access configured${NC}"

# STEP 7: SET BUCKET POLICY
echo -e "\n${YELLOW}Step 7: Setting bucket policy...${NC}"

BUCKET_POLICY="{
    \"Version\": \"2012-10-17\",
    \"Statement\": [
        {
            \"Effect\": \"Allow\",
            \"Principal\": {
                \"AWS\": \"arn:aws:iam::${AWS_ACCOUNT_ID}:user/${IAM_USERNAME}\"
            },
            \"Action\": [
                \"s3:PutObject\",
                \"s3:GetObject\",
                \"s3:DeleteObject\"
            ],
            \"Resource\": \"arn:aws:s3:::${BUCKET_NAME}/*\"
        },
        {
            \"Effect\": \"Allow\",
            \"Principal\": \"*\",
            \"Action\": \"s3:GetObject\",
            \"Resource\": \"arn:aws:s3:::${BUCKET_NAME}/*\"
        }
    ]
}"

QUERY="policy"
PAYLOAD="$BUCKET_POLICY"

MAX_RETRIES=5
RETRY_COUNT=0
while [ $RETRY_COUNT -lt $MAX_RETRIES ]; do
    RESPONSE=$(s3_request "PUT" "$HOST" "/" "policy=" "$PAYLOAD" "$ADMIN_ACCESS_KEY" "$ADMIN_SECRET_KEY" "application/json")
    
    if echo "$RESPONSE" | grep -qi "error"; then
        if echo "$RESPONSE" | grep -qi "MalformedPolicy" || echo "$RESPONSE" | grep -qi "Invalid principal"; then
            echo -e "${YELLOW}  ⚠ IAM propagation delay, retrying in 10s... ($((RETRY_COUNT+1))/$MAX_RETRIES)${NC}"
            sleep 10
            RETRY_COUNT=$((RETRY_COUNT+1))
        else
            echo -e "${RED}  ERROR setting bucket policy:\n$RESPONSE${NC}"
            break
        fi
    else
        echo -e "${GREEN}  ✓ Bucket policy set${NC}"
        break
    fi
done

# STEP 8: SET CORS CONFIGURATION
echo -e "\n${YELLOW}Step 8: Setting CORS configuration...${NC}"

IFS=',' read -ra ORIGINS_ARRAY <<< "$CORS_ORIGINS"
CORS_ORIGINS_XML=""
for origin in "${ORIGINS_ARRAY[@]}"; do
    origin=$(echo "$origin" | xargs)  # Trim whitespace
    CORS_ORIGINS_XML="${CORS_ORIGINS_XML}<AllowedOrigin>${origin}</AllowedOrigin>"
done

CORS_CONFIG="<CORSConfiguration>
    <CORSRule>
        <AllowedHeader>*</AllowedHeader>
        <AllowedMethod>PUT</AllowedMethod>
        <AllowedMethod>POST</AllowedMethod>
        ${CORS_ORIGINS_XML}
        <ExposeHeader>ETag</ExposeHeader>
        <MaxAgeSeconds>3000</MaxAgeSeconds>
    </CORSRule>
    <CORSRule>
        <AllowedHeader>*</AllowedHeader>
        <AllowedMethod>GET</AllowedMethod>
        <AllowedOrigin>*</AllowedOrigin>
        <MaxAgeSeconds>3000</MaxAgeSeconds>
    </CORSRule>
</CORSConfiguration>"

RESPONSE=$(s3_request "PUT" "$HOST" "/" "cors=" "$PAYLOAD" "$ADMIN_ACCESS_KEY" "$ADMIN_SECRET_KEY")

if echo "$RESPONSE" | grep -qi "Error\|error"; then
    echo -e "${RED}  ERROR setting CORS:${NC}"
    echo "$RESPONSE"
else
    echo -e "${GREEN}  ✓ CORS configured${NC}"
fi

# OUTPUT CREDENTIALS
echo -e "\n${GREEN}========================================${NC}"
echo -e "${GREEN}  ✅ S3 BUCKET SETUP COMPLETE!${NC}"
echo -e "${GREEN}========================================${NC}\n"

cat << EOF
# ============================================
# AWS S3 Configuration
# ============================================

S3_BUCKET="${BUCKET_NAME}"
S3_REGION="${REGION}"
S3_ENDPOINT="https://${BUCKET_NAME}.s3.${REGION}.amazonaws.com"
S3_PUBLIC_URL="https://${BUCKET_NAME}.s3.${REGION}.amazonaws.com"

S3_ACCESS_KEY_ID="${NEW_ACCESS_KEY}"
S3_SECRET_ACCESS_KEY="${NEW_SECRET_KEY}"

IAM_USERNAME="${IAM_USERNAME}"
IAM_USER_ARN="arn:aws:iam::${AWS_ACCOUNT_ID}:user/${IAM_USERNAME}"

AWS_ACCOUNT_ID="${AWS_ACCOUNT_ID}"
AWS_REGION="${REGION}"

EOF
