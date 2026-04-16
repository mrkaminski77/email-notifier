import azure.functions as func
import logging
import os
import json
import requests
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.core.exceptions import ResourceNotFoundError, ClientAuthenticationError

app = func.FunctionApp()

# --- Helper Functions ---

def get_keyvault_client() -> SecretClient:
    """Initializes and returns the Key Vault Secret Client using Managed Identity."""
    keyvault_url = os.environ.get("KEYVAULT_URL")
    if not keyvault_url:
        raise ValueError("KEYVAULT_URL environment variable is missing.")
    
    # DefaultAzureCredential handles Managed Identity in Azure, and local dev credentials (like Azure CLI) locally
    credential = DefaultAzureCredential()
    return SecretClient(vault_url=keyvault_url, credential=credential)

def get_graph_token(client_id: str, client_secret: str, tenant_id: str) -> str:
    """Authenticates with Azure AD and returns a Microsoft Graph access token."""
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    payload = {
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials"
    }
    response = requests.post(url, data=payload, timeout=10)
    response.raise_for_status()
    return response.json().get("access_token")

def send_email_via_graph(token: str, sender_email: str, recipient_email: str, subject: str, content: str):
    """Sends an email using the Microsoft Graph API."""
    url = f"https://graph.microsoft.com/v1.0/users/{sender_email}/sendMail"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
    email_payload = {
        "message": {
            "subject": subject,
            "body": {
                "contentType": "HTML",
                "content": content
            },
            "toRecipients": [
                {"emailAddress": {"address": recipient_email}}
            ]
        },
        "saveToSentItems": "false"
    }
    response = requests.post(url, headers=headers, json=email_payload, timeout=10)
    response.raise_for_status()

# --- Endpoints ---

@app.route(route="notify", methods=["POST"])
def notify_endpoint(req: func.HttpRequest) -> func.HttpResponse:
    logging.info("Notify endpoint triggered.")
    
    try:
        body = req.get_json()
    except ValueError:
        return func.HttpResponse("Invalid JSON payload.", status_code=400)

    # 1. Validate required fields
    required_fields = ["data_product", "run_id", "source", "destination", "severity", "message", "config_file"]
    missing_fields = [field for field in required_fields if field not in body]
    if missing_fields:
        return func.HttpResponse(f"Missing required fields: {', '.join(missing_fields)}", status_code=400)

    # 2. Strict destination routing from Environment Variables
    destination_key = body["destination"]
    recipient_email = os.environ.get(destination_key)
    
    if not recipient_email:
        logging.warning(f"Unauthorized or unknown destination key provided: {destination_key}")
        return func.HttpResponse("Invalid destination configuration.", status_code=403)

    # 3. Retrieve configurations
    client_id = os.environ.get("CLIENT_ID")
    secret_name = os.environ.get("SECRET_NAME")
    tenant_id = os.environ.get("TENANT_ID")
    sender_email = os.environ.get("SENDER_EMAIL")

    if not all([client_id, secret_name, tenant_id, sender_email]):
        return func.HttpResponse("Server configuration error. Missing identity or graph environment variables.", status_code=500)

    # 4. Fetch Client Secret from Key Vault
    try:
        kv_client = get_keyvault_client()
        client_secret = kv_client.get_secret(secret_name).value
    except Exception as e:
        logging.error(f"Failed to fetch secret from Key Vault: {str(e)}")
        return func.HttpResponse("Internal Server Error during credential retrieval.", status_code=500)

    # 5. Acquire Token & Send Email
    try:
        token = get_graph_token(client_id, client_secret, tenant_id)
        
        # Format the email content
        subject = f"[{body['severity'].upper()}] Alert: {body['data_product']} (Run: {body['run_id']})"
        html_content = f"""
        <h3>Data Platform Alert</h3>
        <ul>
            <li><b>Severity:</b> {body.get('severity')}</li>
            <li><b>Data Product:</b> {body.get('data_product')}</li>
            <li><b>Run ID:</b> {body.get('run_id')}</li>
            <li><b>Source:</b> {body.get('source')}</li>
            <li><b>Config File:</b> {body.get('config_file')}</li>
        </ul>
        <p><b>Message:</b><br>{body.get('message')}</p>
        """
        
        send_email_via_graph(token, sender_email, recipient_email, subject, html_content)
        
    except requests.exceptions.HTTPError as e:
        logging.error(f"Graph API Error: {e.response.text if e.response else str(e)}")
        return func.HttpResponse("Failed to send notification via Graph API.", status_code=502)
    except Exception as e:
        logging.error(f"Unexpected error: {str(e)}")
        return func.HttpResponse("An unexpected error occurred.", status_code=500)

    return func.HttpResponse("Notification sent successfully.", status_code=200)


@app.route(route="health", methods=["GET"])
def health_endpoint(req: func.HttpRequest) -> func.HttpResponse:
    logging.info("Health endpoint triggered.")
    
    secret_name = os.environ.get("SECRET_NAME")
    if not secret_name:
        return func.HttpResponse("Health check degraded: SECRET_NAME is not configured.", status_code=500)

    try:
        # Check connectivity by fetching the secret
        kv_client = get_keyvault_client()
        kv_client.get_secret(secret_name)
        
        return func.HttpResponse(
            json.dumps({"status": "healthy", "keyvault_connectivity": "ok"}),
            mimetype="application/json",
            status_code=200
        )
    except ClientAuthenticationError:
        return func.HttpResponse(
            json.dumps({"status": "unhealthy", "error": "MSI Authentication failed"}),
            mimetype="application/json",
            status_code=401
        )
    except ResourceNotFoundError:
        return func.HttpResponse(
            json.dumps({"status": "unhealthy", "error": "Secret not found in Key Vault"}),
            mimetype="application/json",
            status_code=404
        )
    except Exception as e:
        logging.error(f"Health check failed: {str(e)}")
        return func.HttpResponse(
            json.dumps({"status": "unhealthy", "error": "Could not connect to Key Vault"}),
            mimetype="application/json",
            status_code=500
        )
