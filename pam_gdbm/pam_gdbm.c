/* This file is part of pam-modules.
 * Copyright (C) 2001-2022 Sergey Poznyakoff
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 3 of the License, or (at your
 * option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <graypam.h>
#include <gdbm.h>
#include <security/pam_modules.h>
#if defined(HAVE_CRYPT_H)
# include <crypt.h>
#else
extern char *crypt(const char *, const char *);
#endif

#define CNTL_AUTHTOK       0x0010 
#define CNTL_CRYPT         0x0020

static char *dbname;
static int cntl_flags = 0;
static long debug_level = 0;

static struct pam_opt pam_opt[] = {
	{ PAM_OPTSTR(debug), pam_opt_long, &debug_level },
	{ PAM_OPTSTR(debug), pam_opt_const, &debug_level, { 1 } },
	{ PAM_OPTSTR(audit), pam_opt_const, &debug_level, { 100 } },
	{ PAM_OPTSTR(waitdebug), pam_opt_null, NULL, { 0 },
	  gray_wait_debug_fun },
	{ PAM_OPTSTR(use_authtok), pam_opt_bitmask, &cntl_flags,
	  { CNTL_AUTHTOK } },
	{ PAM_OPTSTR(crypt), pam_opt_bitmask, &cntl_flags,
	  { CNTL_CRYPT } },
	{ PAM_OPTSTR(dbname), pam_opt_string, &dbname },
 	{ NULL }
};

static int
_pam_parse(pam_handle_t *pamh, int argc, const char **argv)
{
	gray_log_init(0, MODULE_NAME, LOG_AUTHPRIV);
	if (gray_parseopt(pam_opt, argc, argv))
		return PAM_AUTHINFO_UNAVAIL;

	if (!dbname) {
		_pam_log(LOG_CRIT, "dbname option is missing");
		return PAM_AUTHINFO_UNAVAIL;
	}

	return PAM_SUCCESS;
}

static int
_pam_get_password(pam_handle_t *pamh, char **password, const char *prompt)
{
	char *token;
	int retval;
	struct pam_message msg[3], *pmsg[3];
	struct pam_response *resp;
	int i, replies;

	DEBUG(90,("enter _pam_get_password"));
	
	if (cntl_flags & CNTL_AUTHTOK) {
		/*
		 * get the password from the PAM item
		 */
		retval = pam_get_item(pamh, PAM_AUTHTOK,
				      (const void **) &token);
		if (retval != PAM_SUCCESS) {
			_pam_log(LOG_ALERT,
				 "can't retrieve password item: %s",
				 pam_strerror(pamh, retval));
			return retval;
		} else if (token != NULL) {
			*password = token;
			return PAM_SUCCESS;
		} else
			return PAM_AUTHTOK_RECOVER_ERR;
	}

	/*
	 * ask user for the password
	 */
	/* prepare to converse */

	i = 0;
	pmsg[i] = &msg[i];
	msg[i].msg_style = PAM_PROMPT_ECHO_OFF;
	msg[i++].msg = (const void*)prompt;
	replies = 1;

	/* run conversation */
	resp = NULL;
	token = NULL;
	retval = gray_converse(pamh, i, pmsg, &resp);

	if (resp != NULL) {
		if (retval == PAM_SUCCESS) { 	/* a good conversation */
 			token = XSTRDUP(resp[i - replies].resp);
			pam_set_item(pamh, PAM_AUTHTOK, token);
			DEBUG(100,("app returned [%s]", token));
			PAM_DROP_REPLY(resp, 1);
		} else {
			_pam_log(LOG_ERR, "conversation error: %s",
				 pam_strerror(pamh, retval));
		}
		
	} else {
		retval = (retval == PAM_SUCCESS)
			? PAM_AUTHTOK_RECOVER_ERR : retval;
	}

	if (retval == PAM_SUCCESS) {
		/*
		 * keep password as data specific to this module. pam_end()
		 * will arrange to clean it up.
		 */
		retval = pam_set_data(pamh, "password",
				      (void *)token,
				      gray_cleanup_string);
		if (retval != PAM_SUCCESS) {
			_pam_log(LOG_CRIT, 
			         "can't keep password: %s",
				 pam_strerror(pamh, retval));
			gray_pam_delete(token);
		} else {
			*password = token;
			token = NULL;	/* break link to password */
		}
	} else {
		_pam_log(LOG_ERR,
			 "unable to obtain a password: %s",
			 pam_strerror(pamh, retval));
	} 
	
	DEBUG(90,("exit _pam_get_password: %d", retval));
	return retval;
}

PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags,
		    int argc, const char **argv)
{
	const char *username;
	char *password;
	int rc;
	GDBM_FILE dbf;
	datum key, content;
	
	if ((rc = _pam_parse(pamh, argc, argv)) != PAM_SUCCESS)
		return rc;

	/* Get the username */
	rc = pam_get_user(pamh, &username, NULL);
	if (rc != PAM_SUCCESS || !username) {
		DEBUG(1,("cannot get the username"));
		return PAM_SERVICE_ERR;
	}

	/* Get the password */
	if ((rc = _pam_get_password(pamh, &password, "Password:")) != PAM_SUCCESS)
		return rc;

	dbf = gdbm_open(dbname, 0, GDBM_READER, 0, NULL);
	if (!dbf) {
		if (gdbm_check_syserr(gdbm_errno))
			_pam_log(LOG_CRIT,
				 "can't open database file %s: %s: %s",
				 dbname, gdbm_strerror(gdbm_errno),
				 strerror(errno));
		else
			_pam_log(LOG_CRIT, "can't open database file %s: %s",
				 dbname, gdbm_strerror(gdbm_errno));
		return PAM_AUTHINFO_UNAVAIL;
	}

	key.dptr = (char*) username;
	key.dsize = strlen(username);

	content = gdbm_fetch(dbf, key);
	if (content.dptr) {
		if (cntl_flags & CNTL_CRYPT) {
			char *pwstr = malloc(content.dsize + 1);
			if (pwstr) {
				memcpy(pwstr, content.dptr, content.dsize);
				pwstr[content.dsize] = 0;
				if (strcmp(pwstr, crypt(password, pwstr)) == 0)
					rc = PAM_SUCCESS;
				else
					rc = PAM_AUTH_ERR;
				free(pwstr);
			} else
				rc = errno_to_pam(errno);
		} else {
			if (strncmp(password, content.dptr, content.dsize) == 0)
				rc = PAM_SUCCESS;
			else
				rc = PAM_AUTH_ERR;
		}
		free(content.dptr);
	} else if (gdbm_errno == GDBM_ITEM_NOT_FOUND) {
		rc = PAM_USER_UNKNOWN;
	} else {
		_pam_log(LOG_ERR, "%s (looking up for %s): %s",
			 dbname, username, gdbm_db_strerror (dbf));
		rc = PAM_SERVICE_ERR;
	}

	gdbm_close(dbf);
	return rc;
}

PAM_EXTERN
int pam_sm_setcred(pam_handle_t *pamh, int flags,
		   int argc, const char **argv)
{
    return PAM_SUCCESS;
}

