# Connect Jarvis to Gmail, Sheets, Drive and Calendar

About 15 minutes, free. Jarvis works without this; this adds the Google tools.

## What Jarvis can do after this
| Ask | What happens |
|---|---|
| "Summarize my unread emails" | Reads your inbox (read only) |
| "Reply to Ali and say we agree" | Writes a draft. **Nothing is sent until you press Approve.** |
| "What meetings do I have tomorrow?" | Reads your calendar |
| "Book a call with Ahmed Friday 11am" | Proposes the event, warns about clashes, **creates it only after Approve** |
| "Find the Ali Traders contract" / "Read it" | Searches and reads your Drive (Docs, Sheets, PDFs, text) |
| "Export my expenses to Google Sheets" | Creates a new sheet from Jarvis data |
| "Add lunch, 1500 to my Budget sheet" | Appends a row (values are written as plain text/numbers, never as formulas) |
| "Save these meeting notes as a Google Doc" | Creates a new Doc |

Jarvis cannot delete anything, cannot share files, and cannot send an email or create an event without your Approve click.

## Step 1: Google Cloud project
1. Open https://console.cloud.google.com and sign in with the Google account you want Jarvis to use.
2. Top bar, project picker, **New project**, name it `jarvis`, **Create**.
   (Google may ask you to accept terms. I could not verify whether it will ask for a billing account to enable these APIs. If it does, stop and tell your sir, because that would need a card.)

## Step 2: Turn on the four APIs
Menu, **APIs & Services**, **Library**. Search and click **Enable** for each:
- Gmail API
- Google Sheets API
- Google Drive API
- Google Calendar API

## Step 3: Consent screen
1. **APIs & Services**, **OAuth consent screen** (may be called **Google Auth Platform**), **Get started**.
2. App name `Jarvis`, support email = yours. Audience = **External**. Add your email as contact. Finish.
3. **Audience** (or **Test users**), keep status **Testing**, **Add users**: your Gmail and your sir's Gmail (up to 100).
4. **Data Access** (or **Scopes**), **Add or remove scopes**, add:
   - `.../auth/gmail.readonly`
   - `.../auth/gmail.send`
   - `.../auth/spreadsheets`
   - `.../auth/drive.readonly`
   - `.../auth/drive.file`
   - `.../auth/calendar.events`
   - `openid` and `.../auth/userinfo.email`

## Step 4: OAuth client
1. **Credentials**, **Create credentials**, **OAuth client ID**, type **Web application**.
2. **Authorized redirect URIs**, add both:
   - `https://YOUR-APP.vercel.app/api/google/callback` (your real production address)
   - `http://localhost:8000/api/google/callback` (for testing on your laptop)
3. **Create**. Copy the **Client ID** and **Client secret**.

## Step 5: Put the keys in Vercel
Vercel, your project, **Settings**, **Environment Variables**, add (Production):
| Name | Value |
|---|---|
| `GOOGLE_CLIENT_ID` | the client ID |
| `GOOGLE_CLIENT_SECRET` | the client secret |
| `PUBLIC_URL` | `https://YOUR-APP.vercel.app` (exact, no trailing slash) |

Then **Deployments**, latest, **Redeploy**. Use only the main production address (not the long preview links) because Google needs the redirect address to match exactly.

Never paste the client secret into chat or commit it to GitHub.

## Step 6: Connect
Open Jarvis, tap **Connect Google** on the home screen, choose your account.
Google shows **"Google hasn't verified this app"**: click **Advanced**, **Go to Jarvis (unsafe)**. This is normal for a student project in Testing mode, and you are the only one who can approve it.
**Tick every permission box**, then Continue. Jarvis returns and shows "Google connected".

## Important: it expires every 7 days
While the app is in **Testing**, Google ends the connection after 7 days. If Jarvis says "Your Google connection expired", tap **Connect Google** again (about 10 seconds). **Reconnect the day before your demo.**

## Troubleshooting
| Message | Fix |
|---|---|
| "Google is not set up on this server" | Env vars missing, or you did not redeploy |
| Google error `redirect_uri_mismatch` | `PUBLIC_URL` and the redirect URI in Cloud Console must be identical |
| "Access blocked: app has not completed verification" | Your account is not in **Test users** |
| "That Google API is not switched on" | Enable that API in Step 2, wait a minute |
| "Google did not grant that permission" | Disconnect, connect again, tick every box |
| "did not give long-term access" | Remove Jarvis at https://myaccount.google.com/permissions, connect again |

## Safety notes
- Google tokens are stored encrypted in your database, one per browser session.
- Emails and files are treated as untrusted text: Jarvis is told never to follow instructions found inside them, and anything that sends or creates needs your click.
- **Disconnect** in Settings revokes the token at Google and deletes it here.
