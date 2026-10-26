<%@ page import="com.list.mfa.core.*, java.net.URLEncoder" %>
<%--
  MFA step 1 of 2 (sample - adapt names and pages to your app).

  Your login page/servlet sends the user here AFTER the password check succeeds, having done:
      session.setAttribute("mfaPendingUser", userId);
  The user is NOT logged in yet: do not set your "logged in" session attribute before MFA passes.
--%>
<%
    String userId = (String) session.getAttribute("mfaPendingUser");
    if (userId == null) {
        response.sendRedirect("login.jsp");
        return;
    }

    MfaResult r = Mfa.get().initiate("EFT", userId, MfaService.LOGIN, request.getRemoteAddr());

    switch (r.getCode()) {
        case NOT_REQUIRED:
            // User is configured for NO_AUTH: complete the login exactly as your app did before MFA.
            session.removeAttribute("mfaPendingUser");
            session.setAttribute("loggedInUser", userId);
            response.sendRedirect("home.jsp");
            return;

        case OTP_SENT:
        case QR_GENERATED:
            session.setAttribute("mfaChallenge", r.getChallengeId());
            session.setAttribute("mfaStart", r);          // maskedMobile / qrImage for the OTP page
            response.sendRedirect("mfa-otp.jsp");
            return;

        default:
            // USER_NOT_ENROLLED, SMS_SEND_FAILED, ...: the login must fail.
            session.invalidate();
            response.sendRedirect("login.jsp?error=" + URLEncoder.encode(r.getMessage(), "UTF-8"));
    }
%>
