<%@ page import="com.list.mfa.core.*, java.net.URLEncoder" %>
<%--
  MFA step 2 of 2 (sample). GET shows the OTP form (and the QR image for LEGACY_QR users); POST verifies.
--%>
<%
    String userId = (String) session.getAttribute("mfaPendingUser");
    String challengeId = (String) session.getAttribute("mfaChallenge");
    MfaResult start = (MfaResult) session.getAttribute("mfaStart");
    if (userId == null || challengeId == null || start == null) {
        response.sendRedirect("login.jsp");
        return;
    }

    String error = null;
    if ("POST".equalsIgnoreCase(request.getMethod())) {
        MfaResult v = Mfa.get().verify(challengeId, request.getParameter("otp"), request.getRemoteAddr());

        switch (v.getCode()) {
            case VERIFIED:
                session.removeAttribute("mfaChallenge");
                session.removeAttribute("mfaStart");
                session.removeAttribute("mfaPendingUser");
                session.setAttribute("loggedInUser", userId);    // complete the login as your app does
                response.sendRedirect("home.jsp");
                return;

            case INVALID_OTP:
                error = "Incorrect OTP. Attempts left: " + v.getAttemptsLeft();
                break;

            case BAD_REQUEST:
                error = "Please enter the OTP (digits only).";
                break;

            default:
                // LOCKED, EXPIRED, ALREADY_USED, CHALLENGE_NOT_FOUND, INTERNAL_ERROR: start the login again.
                session.invalidate();
                response.sendRedirect("login.jsp?error=" + URLEncoder.encode(v.getMessage(), "UTF-8"));
                return;
        }
    }
%>
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Verify OTP</title>
</head>
<body>
<h3>Second factor</h3>

<% if (start.getQrImage() != null) { %>
    <p>Scan this QR code with the authenticator app and enter the OTP it shows.</p>
    <img src="<%= start.getQrImage() %>" alt="QR code" width="250" height="250">
<% } else { %>
    <p>An OTP has been sent to <b><%= start.getMaskedMobile() %></b>.</p>
<% } %>

<% if (error != null) { %>
    <p style="color:#b00020"><%= error %></p>
<% } %>

<form method="post" action="mfa-otp.jsp" autocomplete="off">
    <input name="otp" inputmode="numeric" pattern="[0-9]{4,10}" maxlength="10" autocomplete="one-time-code"
           required autofocus>
    <button type="submit">Verify</button>
</form>
<p><a href="login.jsp">Cancel</a></p>
</body>
</html>
