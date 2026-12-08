// Intentionally vulnerable scanner sample. Do not use in production.
class JavaXss {
    void render(javax.servlet.http.HttpServletRequest request,
                javax.servlet.http.HttpServletResponse response) throws java.io.IOException {
        response.getWriter().write(request.getParameter("name"));
    }
}
