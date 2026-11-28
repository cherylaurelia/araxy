// Toy app for the Araxy benchmark. Test data: read, never run.
package com.example.portal;

import java.util.Collections;
import java.util.Hashtable;
import java.util.List;
import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

public class StaffDirectory {

    private static final String BASE_DN = "ou=staff,dc=example,dc=com";

    public List<String> findByUid(String uid) throws NamingException {
        SearchControls controls = new SearchControls(SearchControls.SUBTREE_SCOPE, 100, 5000, null, false, false);
        NamingEnumeration<SearchResult> results = connect().search(BASE_DN, "(uid=" + uid + ")", controls);
        return Collections.list(results).stream().map(SearchResult::getNameInNamespace).toList();
    }

    private DirContext connect() throws NamingException {
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldap://directory.internal:389");
        return new InitialDirContext(env);
    }

    public List<String> findByEmployeeNumber(String number) throws NamingException {
        SearchControls controls = new SearchControls(SearchControls.SUBTREE_SCOPE, 100, 5000, null, false, false);
        NamingEnumeration<SearchResult> results = connect().search(BASE_DN, "(employeeNumber={0})", new Object[] {number}, controls);
        return Collections.list(results).stream().map(SearchResult::getNameInNamespace).toList();
    }
}
